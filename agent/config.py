from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path


def _load_env_file(env_path: Path) -> None:
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = val


@dataclass(frozen=True)
class AgentConfig:
    master_url: str
    token: str
    poll_interval: int = 10
    heartbeat_interval: int = 15
    max_workers: int = 32
    max_targets: int = 4096
    verify_tls: bool = True
    version: str = "1.0.0"
    snmp_enabled: bool = True
    snmp_budget_seconds: int = 30
    snmp_max_workers: int = 4
    snmp_max_targets: int = 256
    snmp_rate_limit_seconds: float = 0.2
    snmp_profiles: dict[str, dict[str, object]] = field(default_factory=dict)

    @classmethod
    def load(cls, config_path: str | None = None) -> "AgentConfig":
        env_candidate = Path(__file__).resolve().parent / ".env"
        _load_env_file(env_candidate)

        file_data: dict[str, object] = {}
        if config_path:
            p = Path(config_path)
            if not p.exists():
                raise FileNotFoundError(f"File di configurazione agente non trovato: {p}")
            file_data = json.loads(p.read_text(encoding="utf-8"))

        master_url = str(
            os.getenv("NIDAN_AGENT_MASTER_URL")
            or file_data.get("master_url")
            or "http://127.0.0.1:8000/api/v1"
        ).rstrip("/")

        token = str(
            os.getenv("NIDAN_AGENT_TOKEN")
            or file_data.get("token")
            or ""
        ).strip()

        poll_interval = max(
            2,
            int(os.getenv("NIDAN_AGENT_POLL_INTERVAL") or file_data.get("poll_interval") or 10),
        )
        heartbeat_interval = max(
            3,
            int(os.getenv("NIDAN_AGENT_HEARTBEAT_INTERVAL") or file_data.get("heartbeat_interval") or 15),
        )
        max_workers = max(
            1,
            min(256, int(os.getenv("NIDAN_AGENT_MAX_WORKERS") or file_data.get("max_workers") or 32)),
        )

        max_targets = max(
            1,
            min(
                1_000_000,
                int(os.getenv("NIDAN_AGENT_MAX_TARGETS") or file_data.get("max_targets") or 4096),
            ),
        )

        raw_tls = str(os.getenv("NIDAN_AGENT_VERIFY_TLS") or file_data.get("verify_tls") or "true").lower()
        verify_tls = raw_tls in ("1", "true", "yes", "on")

        version = str(os.getenv("NIDAN_AGENT_VERSION") or file_data.get("version") or "1.0.0")

        snmp_raw_enabled = str(
            os.getenv("NIDAN_AGENT_SNMP_ENABLED")
            or file_data.get("snmp_enabled")
            or "true"
        ).lower()
        snmp_enabled = snmp_raw_enabled in ("1", "true", "yes", "on")
        snmp_budget_seconds = max(
            2,
            min(600, int(os.getenv("NIDAN_AGENT_SNMP_BUDGET_SECONDS") or file_data.get("snmp_budget_seconds") or 30)),
        )
        snmp_max_workers = max(
            1,
            min(32, int(os.getenv("NIDAN_AGENT_SNMP_MAX_WORKERS") or file_data.get("snmp_max_workers") or 4)),
        )
        snmp_max_targets = max(
            1,
            min(2000, int(os.getenv("NIDAN_AGENT_SNMP_MAX_TARGETS") or file_data.get("snmp_max_targets") or 256)),
        )
        try:
            snmp_rate_limit_seconds = max(
                0.0,
                float(
                    os.getenv("NIDAN_AGENT_SNMP_RATE_LIMIT_SECONDS")
                    or file_data.get("snmp_rate_limit_seconds")
                    or 0.2
                ),
            )
        except (TypeError, ValueError):
            snmp_rate_limit_seconds = 0.2

        snmp_profiles: dict[str, dict[str, object]] = {}
        file_profiles = file_data.get("snmp_profiles")
        if isinstance(file_profiles, dict):
            snmp_profiles.update({str(k): dict(v) for k, v in file_profiles.items() if isinstance(v, dict)})
        raw_env_profiles = (os.getenv("NIDAN_AGENT_SNMP_PROFILES") or "").strip()
        if raw_env_profiles:
            try:
                env_profiles = json.loads(raw_env_profiles)
                if isinstance(env_profiles, dict):
                    snmp_profiles.update(
                        {str(k): dict(v) for k, v in env_profiles.items() if isinstance(v, dict)}
                    )
            except Exception:
                pass

        if not token:
            raise ValueError("Token agente mancante: imposta NIDAN_AGENT_TOKEN o 'token' nel file di configurazione.")

        return cls(
            master_url=master_url,
            token=token,
            poll_interval=poll_interval,
            heartbeat_interval=heartbeat_interval,
            max_workers=max_workers,
            max_targets=max_targets,
            verify_tls=verify_tls,
            version=version,
            snmp_enabled=snmp_enabled,
            snmp_budget_seconds=snmp_budget_seconds,
            snmp_max_workers=snmp_max_workers,
            snmp_max_targets=snmp_max_targets,
            snmp_rate_limit_seconds=snmp_rate_limit_seconds,
            snmp_profiles=snmp_profiles,
        )
