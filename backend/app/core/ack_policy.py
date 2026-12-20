# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Operational criticality, severity, ACK and notification policy helpers shared by dashboard
# metrics, event handling, ingest and notification channel routing.

"""Policy helpers for node criticality, severity, ACK prioritization and notification routing."""

from __future__ import annotations

from typing import Any

CRITICALITY_LEVELS: tuple[str, ...] = (
    "critical",
    "important",
    "relevant",
    "normal",
    "negligible",
)
UNCLASSIFIED_CRITICALITY = "relevant"

ACK_POLICY_LEVELS: tuple[str, ...] = ("critical", "important")
DEFAULT_NOTIFICATION_CRITICALITY_LEVELS: tuple[str, ...] = ("critical", "important")

SEVERITY_LEVELS: tuple[str, ...] = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK: dict[str, int] = {level: index for index, level in enumerate(SEVERITY_LEVELS)}

SECURITY_OVERRIDE_EVENT_TYPES: tuple[str, ...] = (
    "vulnerability_discovered",
    "nuclei_scan",
)
HIGH_SEVERITIES: tuple[str, ...] = ("critical", "high")
HIGH_RISK_LEVELS: tuple[str, ...] = ("critical", "danger")

MASS_ANOMALY_EVENT_TYPES: tuple[str, ...] = (
    "host_down",
    "host_discovered",
)
MASS_ANOMALY_THRESHOLD = 5

DELIVERY_MODES: tuple[str, ...] = ("realtime", "digest_15m", "digest_1h")


def normalize_criticality(value: str | None) -> str:
    clean = str(value or "").strip().lower()
    if clean in CRITICALITY_LEVELS:
        return clean
    return UNCLASSIFIED_CRITICALITY


def normalize_severity(value: str | None) -> str:
    clean = str(value or "").strip().lower()
    if clean in SEVERITY_LEVELS:
        return clean
    return "info"


def severity_rank(value: str | None) -> int:
    return SEVERITY_RANK.get(normalize_severity(value), 0)


def derive_event_severity(event_type: str, details: dict[str, Any] | None) -> str:
    """Deriva una severità normalizzata dai dati disponibili dell'evento."""
    clean_type = str(event_type or "").strip().lower()
    details = details if isinstance(details, dict) else {}

    if clean_type == "vulnerability_discovered":
        severity = str(details.get("severity") or "").strip().lower()
        if severity in SEVERITY_LEVELS:
            return severity
        try:
            score = float(details.get("cvss_v3_score"))
            if score >= 9.0:
                return "critical"
            if score >= 7.0:
                return "high"
            if score >= 4.0:
                return "medium"
        except (TypeError, ValueError):
            pass
        return "medium"

    if clean_type == "nuclei_scan":
        risk_level = str(details.get("risk_level") or "").strip().lower()
        mapping = {"critical": "critical", "danger": "high", "warning": "medium", "normal": "low"}
        if risk_level in mapping:
            return mapping[risk_level]
        try:
            if int(details.get("critical_count") or 0) > 0:
                return "critical"
            if int(details.get("high_count") or 0) > 0:
                return "high"
            if int(details.get("medium_count") or 0) > 0:
                return "medium"
        except (TypeError, ValueError):
            pass
        return "low"

    if clean_type == "host_down":
        return "high"
    if clean_type in ("service_changed", "service_closed", "monitor_notification"):
        return "medium"
    if clean_type in ("host_discovered", "host_up", "host_removed", "service_discovered"):
        return "low"
    return "info"


def default_ack_policy() -> dict[str, Any]:
    return {
        "ack_criticalities": list(ACK_POLICY_LEVELS),
        "override_high_severity": True,
        "bulk_spike_threshold": MASS_ANOMALY_THRESHOLD,
    }


def normalize_ack_policy(policy: dict[str, Any] | None) -> dict[str, Any]:
    raw = dict(policy or {})
    raw_levels = (
        raw.get("ack_criticalities")
        if "ack_criticalities" in raw
        else raw.get("ack_criticalities_json", raw.get("criticality_levels"))
    )
    if raw_levels is None:
        levels = list(ACK_POLICY_LEVELS)
    elif isinstance(raw_levels, str):
        levels = [item.strip().lower() for item in raw_levels.split(",") if item.strip()]
    elif isinstance(raw_levels, (list, tuple, set)):
        levels = [str(item).strip().lower() for item in raw_levels if str(item).strip()]
    else:
        levels = []
    selected = {level for level in levels if level in CRITICALITY_LEVELS}
    normalized_levels = [level for level in CRITICALITY_LEVELS if level in selected] or list(ACK_POLICY_LEVELS)

    threshold_raw = raw.get("bulk_spike_threshold", MASS_ANOMALY_THRESHOLD)
    try:
        threshold = max(0, int(threshold_raw))
    except (TypeError, ValueError):
        threshold = MASS_ANOMALY_THRESHOLD

    return {
        "ack_criticalities": normalized_levels,
        "override_high_severity": _coerce_bool(raw.get("override_high_severity", True)),
        "bulk_spike_threshold": threshold,
    }


def normalize_criticality_levels(
    raw_levels: Any,
    *,
    fallback_to_default: bool = True,
) -> list[str]:
    if isinstance(raw_levels, str):
        values = [item.strip().lower() for item in raw_levels.split(",") if item.strip()]
    elif isinstance(raw_levels, (list, tuple, set)):
        values = [str(item).strip().lower() for item in raw_levels if str(item).strip()]
    elif raw_levels is None:
        values = []
    else:
        values = [str(raw_levels).strip().lower()]

    selected = {item for item in values if item in CRITICALITY_LEVELS}
    levels = [level for level in CRITICALITY_LEVELS if level in selected]
    if levels:
        return levels
    if fallback_to_default:
        return list(DEFAULT_NOTIFICATION_CRITICALITY_LEVELS)
    raise ValueError("criticality_levels must contain at least one valid level")


def _coerce_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def normalize_channel_policy(config: dict[str, Any] | None) -> dict[str, Any]:
    cfg = dict(config or {})
    raw_levels = None
    for key in ("allowed_criticalities_json", "allowed_criticalities", "criticality_levels"):
        if key in cfg and cfg.get(key) is not None:
            raw_levels = cfg.get(key)
            break
    if raw_levels is None:
        levels = list(DEFAULT_NOTIFICATION_CRITICALITY_LEVELS)
    else:
        try:
            levels = normalize_criticality_levels(raw_levels, fallback_to_default=False)
        except ValueError:
            # Fallback esplicito per configurazioni legacy non valide.
            levels = list(DEFAULT_NOTIFICATION_CRITICALITY_LEVELS)

    min_severity = normalize_severity(cfg.get("min_severity") or "info")
    if "include_high_sev_override" in cfg and cfg.get("include_high_sev_override") is not None:
        include_high = _coerce_bool(cfg.get("include_high_sev_override"))
    else:
        include_high = _coerce_bool(cfg.get("override_high_severity", False))
    override_mass = _coerce_bool(cfg.get("override_mass_anomaly", False))
    delivery_mode = str(cfg.get("delivery_mode") or "realtime").strip().lower()
    if delivery_mode not in DELIVERY_MODES:
        delivery_mode = "realtime"

    return {
        "criticality_levels": levels,
        "allowed_criticalities": levels,
        "min_severity": min_severity,
        "override_high_severity": include_high,
        "include_high_sev_override": include_high,
        "override_mass_anomaly": override_mass,
        "delivery_mode": delivery_mode,
    }


def is_security_override_event(event_type: str, details: dict[str, Any] | None) -> bool:
    clean_type = str(event_type or "").strip().lower()
    if clean_type not in SECURITY_OVERRIDE_EVENT_TYPES:
        return False
    details = details if isinstance(details, dict) else {}
    severity = derive_event_severity(clean_type, details)
    return severity in HIGH_SEVERITIES


def event_requires_ack(
    event_type: str,
    details: dict[str, Any] | None,
    host_criticality: str | None,
    *,
    mass_anomaly: bool = False,
    policy: dict[str, Any] | None = None,
    severity: str | None = None,
) -> bool:
    pol = normalize_ack_policy(policy)
    level = normalize_criticality(host_criticality)
    if level in pol["ack_criticalities"]:
        return True
    event_severity = normalize_severity(severity) if severity is not None else derive_event_severity(event_type, details)
    if pol["override_high_severity"] and event_severity in HIGH_SEVERITIES:
        return True
    if mass_anomaly and pol["bulk_spike_threshold"] > 0:
        return True
    return False


def channel_accepts_notification(
    config: dict[str, Any] | None,
    host_criticality: str | None,
    *,
    high_severity: bool = False,
    mass_anomaly: bool = False,
    severity: str | None = None,
) -> bool:
    policy = normalize_channel_policy(config)
    level = normalize_criticality(host_criticality)
    event_severity = normalize_severity(severity if severity is not None else ("high" if high_severity else "info"))
    high_event = bool(high_severity or event_severity in HIGH_SEVERITIES)
    high_override = bool(policy["include_high_sev_override"] and high_event)

    if mass_anomaly and policy["override_mass_anomaly"]:
        return True
    if high_override:
        return True
    if level not in policy["allowed_criticalities"]:
        return False
    return severity_rank(event_severity) >= severity_rank(policy["min_severity"])


def channel_policy_from_model(channel: Any) -> dict[str, Any]:
    """Policy effettiva di un canale (colonne esplicite + fallback config legacy)."""
    config = dict(getattr(channel, "config", None) or {})
    columns_allowed = getattr(channel, "allowed_criticalities_json", None)
    columns_override = getattr(channel, "include_high_sev_override", None)
    raw = {
        "allowed_criticalities": columns_allowed if columns_allowed is not None else config.get("criticality_levels"),
        "min_severity": getattr(channel, "min_severity", None) or config.get("min_severity") or "info",
        "include_high_sev_override": columns_override,
        "delivery_mode": getattr(channel, "delivery_mode", None) or config.get("delivery_mode") or "realtime",
        "override_mass_anomaly": config.get("override_mass_anomaly", False),
        "override_high_severity": config.get("override_high_severity", False),
    }
    return normalize_channel_policy(raw)


def resolve_ack_policy_for_site(db: Any, site_id: int | None = None) -> dict[str, Any]:
    """Carica la policy ACK effettiva per sito o il default globale, con fallback sicuro."""
    try:
        from sqlalchemy import select
        from app.models.models import AckPolicy

        row = None
        if site_id is not None:
            row = db.scalar(
                select(AckPolicy)
                .where(AckPolicy.site_id == site_id)
                .order_by(AckPolicy.id.asc())
            )
        if row is None:
            row = db.scalar(
                select(AckPolicy)
                .where(AckPolicy.is_default.is_(True))
                .order_by(AckPolicy.id.asc())
            )
        if row is None:
            return default_ack_policy()
        return normalize_ack_policy(
            {
                "ack_criticalities": row.ack_criticalities_json,
                "override_high_severity": bool(row.override_high_severity),
                "bulk_spike_threshold": int(row.bulk_spike_threshold or 0),
            }
        )
    except Exception:
        return default_ack_policy()


def ack_policy_metadata(policy: dict[str, Any] | None = None) -> dict[str, Any]:
    pol = normalize_ack_policy(policy)
    return {
        "levels": list(pol["ack_criticalities"]),
        "unclassified_fallback": UNCLASSIFIED_CRITICALITY,
        "security_override": bool(pol["override_high_severity"]),
        "mass_anomaly_override": bool(pol["bulk_spike_threshold"] > 0),
        "mass_anomaly_threshold": int(pol["bulk_spike_threshold"]),
    }
