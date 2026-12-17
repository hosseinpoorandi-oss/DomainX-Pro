"""Date helpers for RDAP / WHOIS / TLS date strings."""
from __future__ import annotations

import math
import ssl
from datetime import datetime, timezone

_FORMATS = (
    "%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%Y.%m.%d", "%Y/%m/%d",
    "%d-%b-%Y", "%d-%b-%Y %H:%M:%S", "%d/%m/%Y", "%Y%m%d",
)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def now_iso() -> str:
    return utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")


def fmt(dt: datetime | None) -> str | None:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if dt else None


def parse_datetime(value) -> datetime | None:
    """Parse ISO-8601 or common WHOIS date formats into an aware UTC datetime."""
    if not value:
        return None
    text = str(value).strip().split(" (")[0]
    if not text:
        return None
    dt = None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        for pattern in _FORMATS:
            try:
                dt = datetime.strptime(text, pattern)
                break
            except ValueError:
                continue
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def days_until(dt: datetime | None, now: datetime | None = None) -> int | None:
    if dt is None:
        return None
    now = now or utcnow()
    return math.floor((dt - now).total_seconds() / 86400)


def age_text(dt: datetime | None, now: datetime | None = None) -> str | None:
    if dt is None:
        return None
    now = now or utcnow()
    if dt > now:
        return None
    months = (now.year - dt.year) * 12 + (now.month - dt.month) - (1 if now.day < dt.day else 0)
    years, months = divmod(max(months, 0), 12)
    return f"{years} year(s), {months} month(s)"


def parse_ssl_date(text: str) -> datetime:
    """Parse the 'Jun  1 12:00:00 2026 GMT' format used by ssl.getpeercert()."""
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(text), tz=timezone.utc)
