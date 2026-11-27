"""Public checks for the content security policy report intake."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from engine.cspre import report as cspre


def _valid(directive="script-src", origin="https://app.example", now=None):
    now = now or datetime(2026, 11, 19, 10, 0, tzinfo=timezone.utc)
    return {
        "type": "csp-report",
        "directive": directive,
        "origin": origin,
        "time": now,
        "received": now,
        "size": 120,
    }


def test_parse_report_normalises_fields_and_guards_the_body_size():
    body = json.dumps(
        {
            "csp-report": {
                "document-uri": "https://app.example/dashboard",
                "violated-directive": "script-src 'self'",
                "effective-directive": "script-src",
                "date": "2026-11-19T10:00:00Z",
            }
        }
    )

    parsed = cspre.parse_report(body)
    assert parsed["type"] == "csp-report"
    assert parsed["directive"] == "script-src"
    assert parsed["origin"] == "https://app.example"
    assert parsed["time"].year == 2026
    assert parsed["size"] == len(body.encode("utf-8"))

    oversized = json.dumps(
        {
            "csp-report": {
                "document-uri": "https://app.example/",
                "effective-directive": "script-src",
                "padding": "x" * 9000,
            }
        }
    )
    with pytest.raises(ValueError):
        cspre.parse_report(oversized)


def test_content_type_accepts_only_report_media_types():
    policy = {"content_types": ("application/csp-report",)}

    assert cspre.check_content_type("application/csp-report; charset=utf-8", policy) is True
    assert cspre.check_content_type("text/html", policy) is False


def test_origin_check_uses_the_document_origin():
    allowed = ("https://reports.good.example",)

    assert cspre.check_origin({"origin": "https://reports.good.example"}, allowed) is True
    assert cspre.check_origin({"origin": "https://evil.example"}, allowed) is False


def test_dedupe_removes_repeated_reports():
    base = {"type": "csp-report", "directive": "script-src", "origin": "https://app.example"}

    result = cspre.dedupe([base, dict(base)])
    assert len(result) == 1


def test_batch_keeps_two_reports_independent():
    now = datetime(2026, 11, 19, 10, 0, tzinfo=timezone.utc)
    store = {}

    without_directive = _valid(directive="", now=now)
    fine = _valid(directive="img-src", now=now)

    result = cspre.report_batch([without_directive, fine], store, now)

    assert len(result["accepted"]) == 1
    assert len(result["rejected"]) == 1
    assert result["accepted"][0]["directive"] == "img-src"