"""
Optional AI Assistant Integration (OpenRouter & Local Ollama).
- AI is strictly optional and never required for scanning or core analysis.
- API keys are stored only in OS-protected SecretVault (never frontend localStorage, never logs, never reports).
- AI cannot execute shell commands, modify scope, or start scans.
- OpenRouter requests require explicit user disclosure acknowledgement before transmitting target data.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import httpx

from app.core.database import Database
from app.core.security import SecretVault, redact_secrets
from app.models.schemas import AIAnalyzeRequest, AIConfigUpdate

OPENROUTER_DATA_DISCLOSURE = (
    "Enabling OpenRouter transmits the selected sanitized finding/scan context to external "
    "OpenRouter API servers (https://openrouter.ai) for explanation and remediation drafting. "
    "API keys are never included in prompts, logs, or reports. Use local Ollama if data must remain strictly offline."
)


class AIService:
    """Read-only AI explanation, correlation, and remediation assistant."""

    def __init__(self, db: Database, vault: SecretVault) -> None:
        self.db = db
        self.vault = vault

    def get_config_public(self) -> Dict[str, Any]:
        cfg = self.db.get_setting("ai_config", {}) or {}
        has_key = self.vault.has_secret("openrouter_api_key")
        return {
            "provider": cfg.get("provider", "none"),
            "openrouter_has_key": has_key,
            "openrouter_key_masked": self.vault.mask_secret("openrouter_api_key") if has_key else None,
            "openrouter_model": cfg.get("openrouter_model", "openai/gpt-4o-mini"),
            "openrouter_custom_model": cfg.get("openrouter_custom_model", ""),
            "openrouter_disclosure_accepted": bool(cfg.get("openrouter_disclosure_accepted", False)),
            "openrouter_disclosure_text": OPENROUTER_DATA_DISCLOSURE,
            "ollama_url": cfg.get("ollama_url", "http://127.0.0.1:11434"),
            "ollama_model": cfg.get("ollama_model", "llama3.1"),
        }

    def update_config(self, req: AIConfigUpdate) -> Dict[str, Any]:
        if req.openrouter_api_key is not None and req.openrouter_api_key.strip():
            self.vault.set_secret("openrouter_api_key", req.openrouter_api_key.strip())
        self.db.set_setting(
            "ai_config",
            {
                "provider": req.provider,
                "openrouter_model": req.openrouter_model,
                "openrouter_custom_model": req.openrouter_custom_model,
                "openrouter_disclosure_accepted": req.openrouter_disclosure_accepted,
                "ollama_url": req.ollama_url.rstrip("/"),
                "ollama_model": req.ollama_model,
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
                return {"connected": True, "url": base, "models": models, "error": None}
        except Exception as exc:
            return {"connected": False, "url": base, "models": [], "error": redact_secrets(str(exc))}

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
        provider = cfg["provider"]
        if provider == "none":
            raise ValueError("AI provider is disabled. Configure Ollama or OpenRouter in Settings first.")

        system_prompt = (
            "You are a defensive cybersecurity analyst assisting inside AegisScope. "
            "Provide clear, accurate defensive explanations, impact analysis, and remediation steps. "
            "Never suggest offensive exploitation payloads, credential attacks, or scope bypasses."
        )
        safe_context = redact_secrets(context_text[:8000])
        user_prompt = f"Task: {req.task_type}\n\nSanitized Assessment Data:\n{safe_context}"

        if provider == "ollama":
            url = f"{cfg['ollama_url'].rstrip('/')}/api/chat"
            payload = {
                "model": cfg["ollama_model"],
                "stream": False,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
            try:
                async with httpx.AsyncClient(timeout=45.0) as client:
                    resp = await client.post(url, json=payload)
                    resp.raise_for_status()
                    msg = (resp.json().get("message") or {}).get("content", "")
                    return {"provider": "ollama", "model": cfg["ollama_model"], "response": msg}
            except Exception as exc:
                raise RuntimeError(f"Ollama connection failed: {redact_secrets(str(exc))}") from exc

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
