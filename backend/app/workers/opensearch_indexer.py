from __future__ import annotations

import json
import logging
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
import uuid

from app.config import get_settings

logger = logging.getLogger(__name__)

DEFAULT_EVENTS_INDEX = "sentinelx-security-events"

EVENTS_INDEX_MAPPING: dict[str, Any] = {
    "mappings": {
        "properties": {
            "event_id": {"type": "keyword"},
            "organization_id": {"type": "keyword"},
            "external_event_id": {"type": "keyword"},
            "source": {"type": "keyword"},
            "source_type": {"type": "keyword"},
            "event_type": {"type": "keyword"},
            "severity": {"type": "keyword"},
            "source_ip": {"type": "ip"},
            "destination_ip": {"type": "ip"},
            "hostname": {"type": "keyword"},
            "asset_id": {"type": "keyword"},
            "actor": {"type": "keyword"},
            "action": {"type": "keyword"},
            "outcome": {"type": "keyword"},
            "message": {"type": "text"},
            "out_of_order": {"type": "boolean"},
            "timestamp": {"type": "date"},
            "ingested_at": {"type": "date"},
        }
    }
}


def get_events_index_name(organization_id: str | uuid.UUID | None = None) -> str:
    """Return the OpenSearch index name for security events."""
    if organization_id:
        return f"{DEFAULT_EVENTS_INDEX}-{str(organization_id).lower()}"
    return DEFAULT_EVENTS_INDEX


def _http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | str | None = None,
    content_type: str = "application/json",
    timeout: float = 3.0,
) -> tuple[int, dict[str, Any]]:
    data: bytes | None = None
    if payload is not None:
        data = payload.encode("utf-8") if isinstance(payload, str) else json.dumps(payload).encode("utf-8")
    req = Request(url, data=data, method=method)
    req.add_header("Content-Type", content_type)
    with urlopen(req, timeout=timeout) as resp:  # noqa: S310
        raw = resp.read().decode("utf-8")
        return resp.status, json.loads(raw) if raw else {}


def ensure_events_index(index_name: str = DEFAULT_EVENTS_INDEX, opensearch_url: str | None = None) -> bool:
    """Create the OpenSearch security-events index with mapping if it does not exist."""
    base_url = (opensearch_url or get_settings().opensearch_url).rstrip("/")
    if not base_url:
        return False
    try:
        status_code, _ = _http_json(f"{base_url}/{index_name}", method="HEAD")
        return 200 <= status_code < 300
    except HTTPError as exc:
        if exc.code != 404:
            logger.warning("OpenSearch HEAD %s returned %s", index_name, exc.code)
            return False
    except (URLError, TimeoutError, OSError) as exc:
        logger.debug("OpenSearch unavailable during index check: %s", exc)
        return False

    try:
        status_code, _ = _http_json(
            f"{base_url}/{index_name}",
            method="PUT",
            payload=EVENTS_INDEX_MAPPING,
        )
        return 200 <= status_code < 300
    except HTTPError as exc:
        if exc.code == 400 and "resource_already_exists_exception" in exc.read().decode("utf-8", errors="ignore"):
            return True
        logger.warning("OpenSearch index creation failed: %s", exc)
        return False
    except (URLError, TimeoutError, OSError) as exc:
        logger.debug("OpenSearch unavailable during index creation: %s", exc)
        return False


def index_event(
    event_doc: dict[str, Any],
    *,
    opensearch_url: str | None = None,
    index_name: str | None = None,
) -> bool:
    """Index a single normalized security event document into OpenSearch."""
    base_url = (opensearch_url or get_settings().opensearch_url).rstrip("/")
    if not base_url:
        return False

    target_index = index_name or get_events_index_name(event_doc.get("organization_id"))
    if not ensure_events_index(target_index, opensearch_url=base_url):
        return False

    doc_id = str(event_doc.get("event_id") or uuid.uuid4())
    try:
        status_code, _ = _http_json(
            f"{base_url}/{target_index}/_doc/{doc_id}",
            method="PUT",
            payload=event_doc,
        )
        return 200 <= status_code < 300
    except (HTTPError, URLError, TimeoutError, OSError) as exc:
        logger.debug("Failed to index event %s in OpenSearch: %s", doc_id, exc)
        return False


def bulk_index_events(
    event_docs: list[dict[str, Any]],
    *,
    opensearch_url: str | None = None,
) -> dict[str, int]:
    """Bulk index normalized security events into OpenSearch."""
    if not event_docs:
        return {"indexed": 0, "failed": 0}

    base_url = (opensearch_url or get_settings().opensearch_url).rstrip("/")
    if not base_url:
        return {"indexed": 0, "failed": len(event_docs)}

    ndjson_lines: list[str] = []
    ensured_indices: set[str] = set()
    for doc in event_docs:
        target_index = get_events_index_name(doc.get("organization_id"))
        if target_index not in ensured_indices:
            if not ensure_events_index(target_index, opensearch_url=base_url):
                return {"indexed": 0, "failed": len(event_docs)}
            ensured_indices.add(target_index)
        doc_id = str(doc.get("event_id") or uuid.uuid4())
        ndjson_lines.append(json.dumps({"index": {"_index": target_index, "_id": doc_id}}))
        ndjson_lines.append(json.dumps(doc))

    payload = "\n".join(ndjson_lines) + "\n"
    try:
        status_code, body = _http_json(
            f"{base_url}/_bulk",
            method="POST",
            payload=payload,
            content_type="application/x-ndjson",
        )
        if not (200 <= status_code < 300):
            return {"indexed": 0, "failed": len(event_docs)}
        items = body.get("items", [])
        failed = sum(1 for item in items if item.get("index", {}).get("error"))
        return {"indexed": len(event_docs) - failed, "failed": failed}
    except (HTTPError, URLError, TimeoutError, OSError) as exc:
        logger.debug("OpenSearch bulk index failed: %s", exc)
        return {"indexed": 0, "failed": len(event_docs)}


def search_events(
    organization_id: str | uuid.UUID,
    *,
    query: str | None = None,
    severity: str | None = None,
    limit: int = 50,
    opensearch_url: str | None = None,
) -> list[dict[str, Any]]:
    """Search indexed security events for a tenant in OpenSearch."""
    base_url = (opensearch_url or get_settings().opensearch_url).rstrip("/")
    if not base_url:
        return []

    target_index = get_events_index_name(organization_id)
    must_clauses: list[dict[str, Any]] = [{"term": {"organization_id": str(organization_id)}}]
    if severity:
        must_clauses.append({"term": {"severity": severity.strip().lower()}})
    if query:
        must_clauses.append(
            {
                "multi_match": {
                    "query": query,
                    "fields": ["event_type", "source", "message", "hostname", "actor"],
                }
            }
        )

    search_body = {
        "size": limit,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {"must": must_clauses}},
    }
    try:
        status_code, body = _http_json(
            f"{base_url}/{target_index}/_search",
            method="POST",
            payload=search_body,
        )
        if not (200 <= status_code < 300):
            return []
        hits = body.get("hits", {}).get("hits", [])
        return [hit["_source"] for hit in hits if "_source" in hit]
    except (HTTPError, URLError, TimeoutError, OSError):
        return []


def check_opensearch_health(opensearch_url: str | None = None) -> dict[str, Any]:
    """Check OpenSearch cluster health status."""
    base_url = (opensearch_url or get_settings().opensearch_url).rstrip("/")
    if not base_url:
        return {"status": "unavailable"}
    try:
        _status_code, body = _http_json(f"{base_url}/_cluster/health", method="GET")
        return body
    except (HTTPError, URLError, TimeoutError, OSError) as exc:
        return {"status": "unavailable", "error": type(exc).__name__}
