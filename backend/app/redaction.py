"""Safe logging and audit detail. Secret-named fields are removed; free text becomes a digest."""

import hashlib
from typing import Any

SECRET_MARKERS = ("key", "token", "secret", "password", "authorization", "credential", "cookie")
FREE_TEXT_FIELDS = {"description", "purpose", "scenario", "source_excerpt"}


def digest_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def body_digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            lowered = str(key).lower()
            if any(marker in lowered for marker in SECRET_MARKERS):
                cleaned[key] = "[redacted]"
            elif key in FREE_TEXT_FIELDS and isinstance(item, str):
                cleaned[key] = digest_text(item)
            else:
                cleaned[key] = redact(item)
        return cleaned
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


def audit_detail(raw_body: bytes, **fields: Any) -> dict[str, Any]:
    """Audit detail holds a digest of the request body and redacted fields. The body itself is never stored."""
    return {"body_digest": body_digest(raw_body), **redact(fields)}
