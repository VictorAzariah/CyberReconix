"""
Optional AI Service supporting three independently configurable providers + Master Disable switch:
1. OpenRouter (OS-vaulted API key + explicit external transmission disclosure)
2. Ollama (local/custom endpoint + model discovery)
3. Built-in lightweight Qwen 3.5 2B profile (`qwen3.5:2b` ~1.3 GB Q4_K_M via local runtime)

AI never overrides deterministic severity rules, expands scope, or executes shell commands.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

import httpx

from app.core.database import Database
from app.core.security import SecretVault, redact_secrets
from app.models.schemas import AIAnalyzeRequest, AIConfigUpdate

OPENROUTER_DATA_DISCLOSURE = (
    "Enabling OpenRouter transmits sanitized finding/scan context to external OpenRouter API servers "
    "(https://openrouter.ai). API keys, raw credentials, and confidential targets are never transmitted "
    "without explicit acknowledgement. Choose Ollama or built-in qwen3.5:2b for 100% local inference."
)

BUILTIN_QWEN_METADATA = {
    "model_id": "qwen3.5:2b",
    "quantization": "Q4_K_M",
    "estimated_ram_gb": 1.3,
    "gguf_sources": [
        "unsloth/Qwen3.5-2B-GGUF",
        "bartowski/Qwen_Qwen3.5-2B-GGUF",
    ],
    "note": "Lightweight 2B quantized model suited for 16 GB RAM CPU/iGPU hosts via local Ollama runtime.",
}


class AIService:
    """Read-only AI analyst & CyberReconix chatbot assistant."""

    def __init__(self, db: Database, vault: SecretVault) -> None:
        self.db = db
        self.vault = vault

    def get_config_public(self) -> Dict[str, Any]:
        cfg = self.db.get_setting("ai_config", {}) or {}
        has_key = self.vault.has_secret("openrouter_api_key")
        return {
            "master_ai_disabled": bool(cfg.get("master_ai_disabled", False)),
            "provider": "none" if cfg.get("master_ai_disabled") else cfg.get("provider", "none"),
            "openrouter_has_key": has_key,
            "openrouter_key_masked": self.vault.mask_secret("openrouter_api_key") if has_key else None,
            "openrouter_model": cfg.get("openrouter_model", "openai/gpt-4o-mini"),
            "openrouter_custom_model": cfg.get("openrouter_custom_model", ""),
            "openrouter_disclosure_accepted": bool(cfg.get("openrouter_disclosure_accepted", False)),
            "openrouter_disclosure_text": OPENROUTER_DATA_DISCLOSURE,
            "ollama_url": cfg.get("ollama_url", "http://127.0.0.1:11434"),
            "ollama_model": cfg.get("ollama_model", "llama3.1"),
            "builtin_qwen_model": cfg.get("builtin_qwen_model", "qwen3.5:2b"),
            "builtin_qwen_endpoint": cfg.get("builtin_qwen_endpoint", "http://127.0.0.1:11434"),
            "builtin_qwen_meta": BUILTIN_QWEN_METADATA,
        }

    def update_config(self, req: AIConfigUpdate) -> Dict[str, Any]:
        if req.openrouter_api_key is not None and req.openrouter_api_key.strip():
            self.vault.set_secret("openrouter_api_key", req.openrouter_api_key.strip())
        self.db.set_setting(
            "ai_config",
            {
                "master_ai_disabled": req.master_ai_disabled,
                "provider": "none" if req.master_ai_disabled else req.provider,
                "openrouter_model": req.openrouter_model,
                "openrouter_custom_model": req.openrouter_custom_model,
                "openrouter_disclosure_accepted": req.openrouter_disclosure_accepted,
                "ollama_url": req.ollama_url.rstrip("/"),
                "ollama_model": req.ollama_model,
                "builtin_qwen_model": req.builtin_qwen_model,
                "builtin_qwen_endpoint": req.builtin_qwen_endpoint.rstrip("/"),
            },
        )
        return self.get_config_public()

    def clear_credentials(self) -> Dict[str, Any]:
        self.vault.delete_secret("openrouter_api_key")
        cfg = self.db.get_setting("ai_config", {}) or {}
        if cfg.get("provider") == "openrouter":
            cfg["provider"] = "none"
            self.db.set_setting("ai_config", cfg)
        return self.get_config_public()

    async def test_ollama(self, ollama_url: Optional[str] = None) -> Dict[str, Any]:
        cfg = self.get_config_public()
        base = (ollama_url or cfg["ollama_url"]).rstrip("/")
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(f"{base}/api/tags")
                resp.raise_for_status()
                models = [m.get("name") for m in (resp.json().get("models") or []) if m.get("name")]
                qwen_ready = any("qwen3.5:2b" in m for m in models)
                return {"connected": True, "url": base, "models": models, "qwen_2b_ready": qwen_ready, "error": None}
        except Exception as exc:
            return {"connected": False, "url": base, "models": [], "qwen_2b_ready": False, "error": redact_secrets(str(exc))}

    async def pull_builtin_qwen(self, endpoint: Optional[str] = None) -> Dict[str, Any]:
        cfg = self.get_config_public()
        base = (endpoint or cfg["builtin_qwen_endpoint"]).rstrip("/")
        model_id = cfg["builtin_qwen_model"] or "qwen3.5:2b"
        try:
            async with httpx.AsyncClient(timeout=120.0) as client:
                resp = await client.post(f"{base}/api/pull", json={"name": model_id, "stream": False})
                resp.raise_for_status()
                return {"pulled": True, "model": model_id, "detail": resp.json()}
        except Exception as exc:
            return {"pulled": False, "model": model_id, "error": redact_secrets(str(exc))}

    async def test_openrouter(self) -> Dict[str, Any]:
        key = self.vault.get_secret("openrouter_api_key")
        if not key:
            return {"connected": False, "error": "No OpenRouter API key stored in OS credential vault."}
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.get(
                    "https://openrouter.ai/api/v1/auth/key",
                    headers={"Authorization": f"Bearer {key}"},
                )
                if resp.status_code == 200:
                    data = resp.json().get("data") or {}
                    return {
                        "connected": True,
                        "usage": data.get("usage"),
                        "limit": data.get("limit"),
                        "label": data.get("label"),
                        "error": None,
                    }
                return {"connected": False, "error": f"OpenRouter returned HTTP {resp.status_code}"}
        except Exception as exc:
            return {"connected": False, "error": redact_secrets(str(exc), [key])}

    async def analyze(self, req: AIAnalyzeRequest, context_text: str) -> Dict[str, Any]:
        cfg = self.get_config_public()
        if cfg["master_ai_disabled"] or cfg["provider"] == "none":
            raise ValueError("AI features are currently disabled. CyberReconix operates deterministically without AI.")

        provider = cfg["provider"]
        system_prompt = (
            "You are the CyberReconix defensive security analyst assistant. "
            "Explain findings, map to CWE and OWASP Top 10, summarize outputs, and provide defensive remediation. "
            "Never suggest exploitation payloads, credential attacks, or scope bypasses, and never override evidence-based severity."
        )
        safe_context = redact_secrets(context_text[:8000])
        user_prompt = f"Task: {req.task_type}\n"
        if req.question:
            user_prompt += f"User Question: {req.question}\n"
        user_prompt += f"\nSanitized Assessment Data:\n{safe_context}"

        if provider in ("ollama", "builtin_qwen"):
            base_url = (cfg["builtin_qwen_endpoint"] if provider == "builtin_qwen" else cfg["ollama_url"]).rstrip("/")
            model_id = cfg["builtin_qwen_model"] if provider == "builtin_qwen" else cfg["ollama_model"]
            payload = {
                "model": model_id,
                "stream": False,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
            try:
                async with httpx.AsyncClient(timeout=45.0) as client:
                    resp = await client.post(f"{base_url}/api/chat", json=payload)
                    resp.raise_for_status()
                    msg = (resp.json().get("message") or {}).get("content", "")
                    return {"provider": provider, "model": model_id, "response": msg}
            except Exception as exc:
                raise RuntimeError(f"Local AI ({provider}) connection failed: {redact_secrets(str(exc))}") from exc

        if provider == "openrouter":
            if not cfg["openrouter_disclosure_accepted"] and not req.confirm_external_transmission:
                raise ValueError(
                    "OpenRouter external data transmission disclosure has not been acknowledged. "
                    "Confirm external transmission before sending target context."
                )
            key = self.vault.get_secret("openrouter_api_key")
            if not key:
                raise ValueError("OpenRouter API key is missing.")
            model = cfg["openrouter_custom_model"].strip() or cfg["openrouter_model"]
            try:
                async with httpx.AsyncClient(timeout=45.0) as client:
                    resp = await client.post(
                        "https://openrouter.ai/api/v1/chat/completions",
                        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                        json={
                            "model": model,
                            "messages": [
                                {"role": "system", "content": system_prompt},
                                {"role": "user", "content": user_prompt},
                            ],
                        },
                    )
                    resp.raise_for_status()
                    choices = resp.json().get("choices") or []
                    content = choices[0]["message"]["content"] if choices else ""
                    usage = resp.json().get("usage") or {}
                    return {"provider": "openrouter", "model": model, "response": content, "usage": usage}
            except Exception as exc:
                raise RuntimeError(f"OpenRouter request failed: {redact_secrets(str(exc), [key])}") from exc

        raise ValueError(f"Unsupported AI provider: {provider}")
