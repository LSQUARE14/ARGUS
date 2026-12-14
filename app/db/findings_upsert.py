"""Atomic, monotonic upserts for normalized scanner findings."""

import json
from typing import Any, cast
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enums import SEVERITY_RANK
from app.schemas.finding import FindingCreate

_SCALAR_FIELDS = ("port", "protocol", "url", "status_code")
_SEVERITY_VALUE_RANK = {severity.value: rank for severity, rank in SEVERITY_RANK.items()}


def _is_empty(value: Any) -> bool:
    return value is None or (isinstance(value, (str, dict, list)) and not value)


def _strip_empty(value: Any) -> Any:
    """Recursively remove empty values without discarding meaningful zero/false values."""
    if isinstance(value, dict):
        cleaned: dict[Any, Any] = {}
        for key, item in value.items():
            cleaned_item = _strip_empty(item)
            if not _is_empty(cleaned_item):
                cleaned[key] = cleaned_item
        return cleaned
    if isinstance(value, list):
        cleaned_list = []
        for item in value:
            cleaned_item = _strip_empty(item)
            if not _is_empty(cleaned_item):
                cleaned_list.append(cleaned_item)
        return cleaned_list
    return value


def _deep_merge(original: Any, incoming: Any) -> Any:
    """Match recon_jsonb_deep_merge: recurse objects, otherwise take incoming."""
    if not isinstance(original, dict) or not isinstance(incoming, dict):
        return incoming
    merged = dict(original)
    for key, incoming_value in incoming.items():
        if key in original:
            merged[key] = _deep_merge(original[key], incoming_value)
        else:
            merged[key] = incoming_value
    return merged


def _source_rank(row: dict[str, Any]) -> int:
    details = row.get("details", {})
    return 2 if details.get("source") == "nmap_grepable" else 1


def _enrichment_score(row: dict[str, Any]) -> int:
    scalar_score = sum(
        not _is_empty(row.get(field))
        for field in ("title", "port", "protocol", "url", "status_code")
    )
    return scalar_score + len(row.get("details", {}))


def _incoming_richer(stored: dict[str, Any], incoming: dict[str, Any]) -> bool:
    stored_rank = _source_rank(stored)
    incoming_rank = _source_rank(incoming)
    return incoming_rank > stored_rank or (
        incoming_rank == stored_rank
        and _enrichment_score(incoming) > _enrichment_score(stored)
    )


def _collapse_pair(
    stored: dict[str, Any], incoming: dict[str, Any]
) -> dict[str, Any]:
    """Collapse two cleaned rows with exactly the SQL conflict semantics."""
    richer = _incoming_richer(stored, incoming)
    merged = dict(stored)
    if _SEVERITY_VALUE_RANK[incoming["severity"]] > _SEVERITY_VALUE_RANK[stored["severity"]]:
        merged["severity"] = incoming["severity"]

    if richer:
        merged["title"] = incoming["title"]
        merged["raw_line"] = incoming["raw_line"]
        merged["step_id"] = incoming["step_id"]
        for field in _SCALAR_FIELDS:
            if not _is_empty(incoming.get(field)):
                merged[field] = incoming[field]
        merged["details"] = _deep_merge(stored["details"], incoming["details"])
    else:
        merged["details"] = _deep_merge(incoming["details"], stored["details"])
    return merged


def _clean_item(
    item: FindingCreate,
    task_id: UUID,
    step_id: UUID,
    project_id: UUID,
) -> dict[str, Any]:
    payload = item.model_dump(mode="json")
    payload.update(
        task_id=str(task_id),
        step_id=str(step_id),
        project_id=str(project_id),
    )
    cleaned = cast("dict[str, Any]", _strip_empty(payload))
    # These non-null columns may be empty after generic recursive cleaning.
    cleaned["details"] = cleaned.get("details", {})
    cleaned["raw_line"] = cleaned.get("raw_line", "")
    return cleaned


def _sql_severity_rank(alias: str) -> str:
    branches = " ".join(
        f"WHEN '{severity}' THEN {rank}" for severity, rank in _SEVERITY_VALUE_RANK.items()
    )
    return f"CASE {alias}.severity {branches} ELSE 0 END"


def _sql_source_rank(alias: str) -> str:
    return (
        f"CASE WHEN {alias}.details->>'source' = 'nmap_grepable' THEN 2 ELSE 1 END"
    )


def _sql_enrichment_score(alias: str) -> str:
    return f"""(
        CASE WHEN {alias}.title <> '' THEN 1 ELSE 0 END
        + CASE WHEN {alias}.port IS NOT NULL THEN 1 ELSE 0 END
        + CASE WHEN NULLIF({alias}.protocol, '') IS NOT NULL THEN 1 ELSE 0 END
        + CASE WHEN NULLIF({alias}.url, '') IS NOT NULL THEN 1 ELSE 0 END
        + CASE WHEN {alias}.status_code IS NOT NULL THEN 1 ELSE 0 END
        + (SELECT count(*) FROM jsonb_object_keys({alias}.details))
    )"""


_STORED_SOURCE_RANK = _sql_source_rank("findings")
_INCOMING_SOURCE_RANK = _sql_source_rank("excluded")
_STORED_SCORE = _sql_enrichment_score("findings")
_INCOMING_SCORE = _sql_enrichment_score("excluded")
_INCOMING_RICHER_SQL = f"""(
    {_INCOMING_SOURCE_RANK} > {_STORED_SOURCE_RANK}
    OR (
        {_INCOMING_SOURCE_RANK} = {_STORED_SOURCE_RANK}
        AND {_INCOMING_SCORE} > {_STORED_SCORE}
    )
)"""

_UPSERT_SQL = f"""
WITH incoming AS (
    SELECT *
    FROM jsonb_to_recordset(CAST(:items AS JSONB)) AS item(
        task_id UUID,
        step_id UUID,
        project_id UUID,
        tool_name VARCHAR,
        finding_type VARCHAR,
        target VARCHAR,
        title VARCHAR,
        severity VARCHAR,
        port INTEGER,
        status_code INTEGER,
        protocol VARCHAR,
        url TEXT,
        details JSONB,
        raw_line TEXT,
        dedup_key VARCHAR,
        discovered_at TIMESTAMPTZ
    )
)
INSERT INTO findings (
    task_id,
    step_id,
    project_id,
    tool_name,
    finding_type,
    target,
    title,
    severity,
    port,
    status_code,
    protocol,
    url,
    details,
    raw_line,
    dedup_key,
    discovered_at
)
SELECT
    task_id,
    step_id,
    project_id,
    tool_name,
    finding_type,
    target,
    title,
    severity,
    port,
    status_code,
    protocol,
    url,
    COALESCE(details, '{{}}'::jsonb),
    raw_line,
    dedup_key,
    discovered_at
FROM incoming
ON CONFLICT (task_id, dedup_key) DO UPDATE SET
    severity = CASE
        WHEN {_sql_severity_rank("excluded")} > {_sql_severity_rank("findings")}
        THEN excluded.severity
        ELSE findings.severity
    END,
    title = CASE WHEN {_INCOMING_RICHER_SQL} THEN excluded.title ELSE findings.title END,
    raw_line = CASE
        WHEN {_INCOMING_RICHER_SQL} THEN excluded.raw_line ELSE findings.raw_line
    END,
    port = CASE
        WHEN {_INCOMING_RICHER_SQL} THEN COALESCE(excluded.port, findings.port)
        ELSE findings.port
    END,
    status_code = CASE
        WHEN {_INCOMING_RICHER_SQL}
        THEN COALESCE(excluded.status_code, findings.status_code)
        ELSE findings.status_code
    END,
    protocol = CASE
        WHEN {_INCOMING_RICHER_SQL}
        THEN COALESCE(NULLIF(excluded.protocol, ''), findings.protocol)
        ELSE findings.protocol
    END,
    url = CASE
        WHEN {_INCOMING_RICHER_SQL}
        THEN COALESCE(NULLIF(excluded.url, ''), findings.url)
        ELSE findings.url
    END,
    details = CASE
        WHEN {_INCOMING_RICHER_SQL}
        THEN recon_jsonb_deep_merge(findings.details, excluded.details)
        ELSE recon_jsonb_deep_merge(excluded.details, findings.details)
    END,
    step_id = CASE
        WHEN {_INCOMING_RICHER_SQL} THEN excluded.step_id ELSE findings.step_id
    END
"""


async def upsert_findings(
    session: AsyncSession,
    task_id: UUID,
    step_id: UUID,
    project_id: UUID,
    items: list[FindingCreate],
) -> None:
    """Commit a same-batch-collapsed finding batch without losing enrichment."""
    if not items:
        return

    collapsed: dict[tuple[str, str], dict[str, Any]] = {}
    for item in items:
        cleaned = _clean_item(item, task_id, step_id, project_id)
        identity = (str(task_id), cleaned["dedup_key"])
        if identity in collapsed:
            collapsed[identity] = _collapse_pair(collapsed[identity], cleaned)
        else:
            collapsed[identity] = cleaned

    try:
        await session.execute(
            text(_UPSERT_SQL),
            {"items": json.dumps(list(collapsed.values()), separators=(",", ":"))},
        )
        await session.commit()
    except Exception:
        await session.rollback()
        raise


__all__ = ["upsert_findings"]
