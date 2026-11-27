"""Content security policy violation report intake.

Browsers send a violation report for every blocked resource, so the intake
path has to be cheap, predictable and hostile input friendly.  Everything in
this module works on plain dictionaries and stays free of third party
dependencies, which keeps it usable from any HTTP framework.

A normalised report carries the keys type, directive, origin, time, received
and size.  A policy carries max_bytes, window, limit and content_types.  The
rate limit store is an ordinary dictionary owned by the caller and reused
between requests.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

DEFAULT_POLICY = {
    "max_bytes": 4096,
    "window": 60,
    "limit": 20,
    "content_types": ("application/csp-report", "application/reports+json"),
}

MAX_REPORT_BYTES = DEFAULT_POLICY["max_bytes"]

_STORE_KEY = "csp-report"


def parse_report(body):
    """Parse one report body into the normalised report dictionary.

    Raises ValueError when the body is larger than the default byte budget or
    when it is not valid utf-8 encoded json.
    """
    if not check_size(body, DEFAULT_POLICY):
        raise ValueError("report body is larger than the byte budget")

    raw = _decode(body)
    try:
        payload = json.loads(raw)
    except ValueError as exc:
        raise ValueError("report body is not valid json") from exc

    entry = _first_entry(payload)
    received = datetime.now(timezone.utc)
    return {
        "type": _text(entry.get("type", "")) or "csp-report",
        "directive": _directive_of(entry),
        "origin": _origin_of(_document_url(entry)),
        "time": _parse_time(entry.get("date", entry.get("timestamp"))) or received,
        "received": received,
        "size": len(raw.encode("utf-8")),
    }


def check_content_type(header, policy=None):
    """Return True when the declared media type may carry a report."""
    policy = policy or DEFAULT_POLICY
    declared = tuple(
        _text(item).lower()
        for item in policy.get("content_types", DEFAULT_POLICY["content_types"])
    )
    value = _text(header).split(";", 1)[0].strip().lower()
    if not value or not declared:
        return False
    return value in declared


def check_origin(report, allowed):
    """Return True when the reporting origin is acceptable."""
    origin = _normalise_origin((report or {}).get("origin", ""))
    if not origin:
        return False
    allowed = tuple(_normalise_origin(item) for item in (allowed or ()))
    allowed = tuple(item for item in allowed if item)
    if not allowed:
        return True
    return origin in allowed


def check_size(body, policy=None):
    """Return True when the body fits the configured byte budget.

    The measurement always uses the actual body, never a caller declared
    length.  A list or tuple is treated as a batch and its members are
    summed, so one budget covers the whole payload.
    """
    policy = policy or DEFAULT_POLICY
    limit = int(policy.get("max_bytes", DEFAULT_POLICY["max_bytes"]))
    if limit <= 0:
        return True
    if isinstance(body, (list, tuple)):
        total = sum(_byte_length(item) for item in body)
    else:
        total = _byte_length(body)
    return total <= limit


def dedupe(reports):
    """Return the reports with repeated entries removed."""
    seen = set()
    unique = []
    for report in reports or ():
        key = _fingerprint(report)
        if key in seen:
            continue
        seen.add(key)
        unique.append(report)
    return unique


def rate_limit(store, origin, now, policy=None):
    """Account for one report from origin and report whether it may be stored.

    The store keeps one bucket per origin for the current policy window, so
    every source gets its own allowance and no source can write reports
    without bound.
    """
    policy = policy or DEFAULT_POLICY
    limit = int(policy.get("limit", DEFAULT_POLICY["limit"]))
    window = int(policy.get("window", DEFAULT_POLICY["window"]))

    bucket = _bucket(store, _text(origin), now, window)
    bucket["count"] += 1
    bucket["limited"] = bucket["count"] > limit
    return not bucket["limited"]


def validate_report(report):
    """Return the list of problems found in one normalised report."""
    report = report or {}
    issues = []

    if not _text(report.get("type", "")):
        issues.append("missing type")
    if not _text(report.get("directive", "")):
        issues.append("missing directive")
    if not _text(report.get("origin", "")):
        issues.append("missing origin")

    return issues


def report_batch(reports, store, now):
    """Process a batch of normalised reports.

    The result carries the accepted reports, the rejected reports and one
    entry per rejection describing the reason.
    """
    accepted = []
    rejected = []
    issues = []
    items = dedupe(list(reports or ()))
    if not items:
        return {"accepted": accepted, "rejected": rejected, "issues": issues}

    for report in items:
        origin = _text((report or {}).get("origin", ""))
        problems = validate_report(report)
        if problems:
            rejected.append(report)
            issues.append({"origin": origin, "problems": problems})
            continue
        if not rate_limit(store, origin, now, DEFAULT_POLICY):
            rejected.append(report)
            issues.append({"origin": origin, "problems": ["rate limited"]})
            continue
        accepted.append(report)

    return {"accepted": accepted, "rejected": rejected, "issues": issues}


def _decode(body):
    """Return the body as text."""
    if isinstance(body, bytes):
        try:
            return body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("report body is not utf-8") from exc
    if isinstance(body, str):
        return body
    raise ValueError("report body must be text or bytes")


def _byte_length(body):
    """Return the size of the body in bytes."""
    if body is None:
        return 0
    if isinstance(body, bytes):
        return len(body)
    if isinstance(body, str):
        return len(body.encode("utf-8"))
    return len(json.dumps(body, ensure_ascii=False, default=str).encode("utf-8"))


def _text(value):
    """Return a trimmed string for any scalar value."""
    if value is None:
        return ""
    return str(value).strip()


def _first_entry(payload):
    """Return the first report entry of a classic or reporting api payload."""
    if isinstance(payload, list):
        head = payload[0] if payload else {}
        if isinstance(head, dict) and isinstance(head.get("body"), dict):
            entry = dict(head["body"])
            kind = _text(head.get("type", ""))
            if kind:
                entry.setdefault("type", kind)
            return entry
        return dict(head) if isinstance(head, dict) else {}
    if isinstance(payload, dict):
        inner = payload.get("csp-report")
        if isinstance(inner, dict):
            return dict(inner)
        return dict(payload)
    return {}


def _document_url(entry):
    """Return the protected document url carried by the entry."""
    for key in ("document-uri", "documentURL", "documentUri", "url"):
        value = _text(entry.get(key, ""))
        if value:
            return value
    return ""


def _origin_of(url):
    """Return the scheme and host of url, or an empty string."""
    text = _text(url)
    if not text:
        return ""
    parts = urlsplit(text)
    if not parts.scheme or not parts.netloc:
        return ""
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}"


def _directive_of(entry):
    """Return the violated directive name."""
    for key in ("effective-directive", "violated-directive", "directive"):
        value = _text(entry.get(key, ""))
        if value:
            return value.split()[0]
    return ""


def _parse_time(value):
    """Return a timezone aware datetime for the reported time."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return _as_datetime(value)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc)
    text = _text(value)
    if not text:
        return None
    try:
        return _as_datetime(datetime.fromisoformat(text.replace("Z", "+00:00")))
    except ValueError:
        return None


def _as_datetime(value):
    """Coerce a timestamp or text into a timezone aware datetime."""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc)
    return _parse_time(value)


def _expired(start, now, window):
    """Return True when the stored window start is older than the window."""
    if start is None:
        return True
    if window <= 0:
        return False
    moment = _as_datetime(now)
    since = _as_datetime(start)
    if moment is None or since is None:
        return True
    return moment - since >= timedelta(seconds=window)


def _bucket(store, origin, now, window):
    """Return the counter bucket for origin in the current window."""
    buckets = store.get(_STORE_KEY)
    if not isinstance(buckets, dict):
        buckets = {}
        store[_STORE_KEY] = buckets
    bucket = buckets.get(origin)
    if bucket is None or _expired(bucket.get("window"), now, window):
        bucket = {"origin": origin, "count": 0, "window": now}
        buckets[origin] = bucket
    return bucket


def _fingerprint(report):
    """Return the identity used to spot a repeated report."""
    report = report or {}
    moment = _as_datetime(report.get("time"))
    stamp = moment.isoformat() if moment is not None else _text(report.get("time"))
    return (
        _text(report.get("type", "")),
        _text(report.get("directive", "")),
        _normalise_origin(report.get("origin", "")),
        stamp,
    )


def _normalise_origin(value):
    """Return a canonical lowercase form of an origin or url."""
    text = _text(value)
    if not text:
        return ""
    if "://" in text:
        normalised = _origin_of(text)
        return normalised or text.lower()
    return text.lower()