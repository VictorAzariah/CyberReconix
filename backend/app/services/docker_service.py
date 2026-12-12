"""Docker Engine health, container log retrieval, and worker restart service."""

from __future__ import annotations

from typing import Any, Dict, List

import psutil

from app.config import DOCKER_MODE


def get_system_resources() -> Dict[str, Any]:
    vm = psutil.virtual_memory()
    return {
        "cpu_percent": psutil.cpu_percent(interval=0.1),
        "memory_percent": vm.percent,
        "memory_used_gb": round(vm.used / (1024**3), 2),
        "memory_total_gb": round(vm.total / (1024**3), 2),
    }


class DockerService:
    """Queries Docker Engine for CyberReconix containers, health checks, logs, and worker restarts."""

    def _client(self):
        import docker
        return docker.from_env(timeout=4)

    def get_status(self) -> Dict[str, Any]:
        resources = get_system_resources()
        try:
            client = self._client()
            client.ping()
            containers = client.containers.list(all=True, filters={"label": "com.cyberreconix.service"})
            if not containers:
                containers = [c for c in client.containers.list(all=True) if "cyberreconix" in c.name.lower()]
            items: List[Dict[str, Any]] = []
            for c in containers:
                state = c.attrs.get("State") or {}
                health = (state.get("Health") or {}).get("Status", "none")
                config_img = (c.attrs.get("Config") or {}).get("Image") or ""
                try:
                    img_name = c.image.tags[0] if c.image.tags else str(c.image.short_id)
                except Exception:
                    img_name = config_img or str(c.attrs.get("Image", ""))[:19]
                items.append({
                    "id": c.short_id,
                    "name": c.name,
                    "service": (c.labels or {}).get("com.cyberreconix.service") or c.name,
                    "status": c.status,
                    "health": health,
                    "image": img_name,
                })
            return {
                "docker_available": True,
                "docker_mode": DOCKER_MODE,
                "containers": items,
                "resources": resources,
                "error": None,
            }
        except Exception as exc:
            return {
                "docker_available": False,
                "docker_mode": DOCKER_MODE,
                "containers": [],
                "resources": resources,
                "error": f"Docker daemon unavailable or socket not mounted ({exc}). Running in native local mode.",
            }

    def get_logs(self, container_name: str, tail: int = 120) -> Dict[str, Any]:
        try:
            client = self._client()
            container = client.containers.get(container_name)
            if "cyberreconix" not in container.name.lower() and not (container.labels or {}).get("com.cyberreconix.service"):
                raise PermissionError("Refusing access to non-CyberReconix container.")
            raw = container.logs(tail=tail).decode("utf-8", errors="replace")
            return {"container": container.name, "logs": raw}
        except Exception as exc:
            return {"container": container_name, "logs": "", "error": str(exc)}

    def restart_container(self, container_name: str) -> Dict[str, Any]:
        try:
            client = self._client()
            container = client.containers.get(container_name)
            if "cyberreconix" not in container.name.lower() and not (container.labels or {}).get("com.cyberreconix.service"):
                raise PermissionError("Refusing restart of non-CyberReconix container.")
            container.restart(timeout=10)
            return {"restarted": container.name, "status": "ok"}
        except Exception as exc:
            return {"restarted": container_name, "status": "error", "error": str(exc)}
