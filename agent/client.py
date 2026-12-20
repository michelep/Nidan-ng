from __future__ import annotations

from typing import Any
import httpx


class MasterApiClient:
    def __init__(self, master_url: str, token: str, verify_tls: bool = True, timeout: float = 30.0) -> None:
        self.base_url = master_url.rstrip("/")
        self._client = httpx.Client(
            timeout=timeout,
            verify=verify_tls,
            headers={
                "X-Agent-Token": token,
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )

    def close(self) -> None:
        self._client.close()

    def send_heartbeat(self, status: str, version: str) -> dict[str, Any]:
        resp = self._client.post(
            f"{self.base_url}/agents/heartbeat",
            json={"status": status, "version": version},
        )
        resp.raise_for_status()
        data = resp.json()
        return data if isinstance(data, dict) else {}

    def poll_next_job(self) -> dict[str, Any] | None:
        resp = self._client.get(f"{self.base_url}/agents/jobs/next")
        resp.raise_for_status()
        data = resp.json()
        if isinstance(data, dict):
            job = data.get("job")
            return job if isinstance(job, dict) else None
        return None

    def submit_results(
        self,
        job_id: int,
        status: str,
        hosts: list[dict[str, Any]] | None = None,
        error_message: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "status": status,
            "hosts": hosts or [],
            "error_message": error_message,
        }
        resp = self._client.post(f"{self.base_url}/agents/jobs/{job_id}/results", json=payload)
        resp.raise_for_status()
        data = resp.json()
        return data if isinstance(data, dict) else {}

    def poll_monitors(self) -> list[dict[str, Any]]:
        resp = self._client.get(f"{self.base_url}/agents/monitors/next")
        resp.raise_for_status()
        data = resp.json()
        if isinstance(data, dict):
            monitors = data.get("monitors")
            return monitors if isinstance(monitors, list) else []
        return []

    def submit_monitor_results(self, results: list[dict[str, Any]]) -> dict[str, Any]:
        resp = self._client.post(
            f"{self.base_url}/agents/monitors/results",
            json={"results": results or []},
        )
        resp.raise_for_status()
        data = resp.json()
        return data if isinstance(data, dict) else {}

    def report_capabilities(self, capabilities: dict[str, Any]) -> dict[str, Any]:
        resp = self._client.post(
            f"{self.base_url}/agents/capabilities",
            json={"capabilities": capabilities},
        )
        resp.raise_for_status()
        data = resp.json()
        return data if isinstance(data, dict) else {}
