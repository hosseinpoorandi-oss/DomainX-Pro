"""Domain / URL validation and normalisation (IDN aware)."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit


class ValidationError(ValueError):
    """Raised when user input is not a usable domain or URL."""


@dataclass(frozen=True)
class Target:
    original: str
    domain: str            # ASCII (punycode) form
    unicode_domain: str
    scheme: str
    path: str

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.domain}{self.path or '/'}"


_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")

_SECOND_LEVEL = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp",
    "com.br", "com.tr", "co.in", "co.za", "com.cn", "com.mx", "com.sa",
    "ac.ir", "co.ir", "org.ir", "net.ir", "sch.ir", "gov.ir", "id.ir",
}


def normalize_target(raw: str) -> Target:
    text = (raw or "").strip()
    if not text:
        raise ValidationError("Please enter a domain name or URL.")
    if any(ch.isspace() for ch in text):
        raise ValidationError("The input must not contain spaces.")
    if "://" not in text:
        text = "https://" + text
    try:
        parts = urlsplit(text)
        host = parts.hostname
    except ValueError as exc:
        raise ValidationError(f"The URL is not valid: {exc}") from exc
    if parts.scheme not in ("http", "https"):
        raise ValidationError("Only http:// and https:// URLs are supported.")
    if not host:
        raise ValidationError("No host name was found in the input.")
    host = host.rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValidationError("IP addresses are not supported. Enter a domain name.")
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValidationError("The domain name contains invalid characters.") from exc
    if len(ascii_host) > 253:
        raise ValidationError("The domain name is too long.")
    labels = ascii_host.split(".")
    if len(labels) < 2:
        raise ValidationError("A domain name must contain at least one dot (example: example.com).")
    for label in labels:
        if not _LABEL.match(label):
            raise ValidationError(f"Invalid domain label: '{label}'.")
    if labels[-1].isdigit():
        raise ValidationError("The top-level domain cannot be numeric.")
    unicode_host = ascii_host.encode("ascii").decode("idna")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return Target(raw.strip(), ascii_host, unicode_host, parts.scheme, path)


def candidate_domains(domain: str) -> list[str]:
    """Return the domain and its parents, longest first, down to the registrable domain."""
    labels = domain.split(".")
    keep = 3 if ".".join(labels[-2:]) in _SECOND_LEVEL else 2
    keep = min(keep, len(labels))
    return [".".join(labels[i:]) for i in range(0, len(labels) - keep + 1)]
