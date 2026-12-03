from app.redaction import audit_detail, redact


def test_secret_fields_are_redacted():
    cleaned = redact({"api_key": "abc", "nested": {"Authorization": "Bearer x"}, "purpose": "hello", "rows": 3})
    assert cleaned["api_key"] == "[redacted]"
    assert cleaned["nested"]["Authorization"] == "[redacted]"
    assert cleaned["purpose"].startswith("sha256:")
    assert cleaned["rows"] == 3


def test_audit_detail_holds_hash_not_body():
    raw = b'{"purpose": "private note about a person", "design_id": "baseline-agent"}'
    detail = audit_detail(raw, purpose="private note about a person")
    assert detail["body_digest"].startswith("sha256:")
    assert "private note" not in str(detail)
