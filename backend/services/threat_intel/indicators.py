"""Indicator-of-compromise (IOC) parsing, re-fanging and normalization.

``normalize_indicator`` turns user input into an :class:`Indicator`:

* types: ``url`` (http/https only), ``domain``, ``ip_address`` (subtype ``ipv4`` /
  ``ipv6``) and ``file_hash`` (subtype ``md5`` / ``sha1`` / ``sha256``). The type names
  match the ``indicator_type`` column of ``IntelObservation``.
* defanged input (``hxxp://``, ``hxxps://``, ``[.]``, ``(.)``, ``{.}``, ``[dot]``,
  ``[:]``, ``[://]``) is re-fanged and flagged with ``defanged_input=True``.
* domains and hashes are lower-cased; Unicode domains are IDNA (UTS-46) encoded; URL
  schemes and hosts are lower-cased/IDNA-encoded while the path and query are kept
  verbatim; URL fragments (``#...``) are dropped (never sent to servers, may hold tokens).
* privacy/relevance control: private, loopback, link-local, multicast, reserved,
  unspecified and other non-globally-routable IPs, and local-only names such as
  ``localhost``, ``*.local`` or ``*.internal`` are marked ``applicable=False`` with a
  reason. Such indicators must never be sent to an external provider.

Invalid input raises :class:`InvalidIndicator` (a ``ValueError``).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

try:  # ``idna`` ships with httpx; fall back to the stdlib IDNA 2003 codec otherwise.
    import idna as _idna
except ImportError:  # pragma: no cover - httpx always installs idna
    _idna = None

MAX_INDICATOR_LENGTH = 2048

INDICATOR_TYPES = ("url", "domain", "ip_address", "file_hash")
HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}

# Names that only resolve inside a private network (RFC 6761/6762/8375 and common
# de-facto internal suffixes). Looking them up externally leaks internal naming and
# cannot produce relevant intelligence.
LOCAL_ONLY_SUFFIXES = (
    "localhost", "local", "internal", "intranet", "lan", "home", "corp", "private",
    "localdomain", "home.arpa", "test", "invalid", "example",
)

_HASH_RE = re.compile(r"[0-9a-fA-F]+")
_DOMAIN_RE = re.compile(
    r"(?=.{1,253}$)(?:(?!-)[a-z0-9_-]{1,63}(?<!-)\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})"
)
_WHITESPACE_OR_CONTROL = re.compile(r"[\s\x00-\x1f\x7f]")

# Re-fanging rules, applied in order (bracketed separators first, then the scheme).
_REFANG_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\[://\]"), "://"),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[/\]"), "/"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\\\."), "."),
    (re.compile(r"\[dot\]|\(dot\)|\{dot\}", re.IGNORECASE), "."),
    (re.compile(r"^hxxp(s?)://", re.IGNORECASE), r"http\1://"),
    (re.compile(r"^h\*\*p(s?)://", re.IGNORECASE), r"http\1://"),
)


class InvalidIndicator(ValueError):
    """The input is not a supported indicator."""


@dataclass(frozen=True)
class Indicator:
    value: str                    # normalized indicator sent to providers
    type: str                     # url | domain | ip_address | file_hash
    subtype: str | None = None    # ipv4 | ipv6 | md5 | sha1 | sha256 (None for url/domain)
    defanged_input: bool = False
    applicable: bool = True       # False => must not be sent to any provider
    reason: str | None = None     # why the indicator is not applicable
    host: str | None = None       # URL host (normalized) for URL indicators

    def to_dict(self) -> dict:
        return {
            "indicator": self.value,
            "indicator_type": self.type,
            "indicator_subtype": self.subtype,
            "defanged_input": self.defanged_input,
            "applicable": self.applicable,
            "reason": self.reason,
        }


def refang(value: str) -> str:
    """Undo common defanging conventions (``hxxp``, ``[.]``, ``(.)``, ``[:]``...)."""
    for pattern, replacement in _REFANG_RULES:
        value = pattern.sub(replacement, value)
    return value


def ip_not_applicable_reason(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Return why an IP must not be looked up externally, or None for a public address."""
    if address.is_unspecified:
        kind = "an unspecified address"
    elif address.is_loopback:
        kind = "a loopback address"
    elif address.is_link_local:
        kind = "a link-local address"
    elif address.is_multicast:
        kind = "a multicast address"
    elif address.is_private:
        kind = "a private or special-purpose address"
    elif address.is_reserved:
        kind = "a reserved address"
    elif not address.is_global:
        kind = "not a globally routable address"
    else:
        return None
    return (f"{address} is {kind}. It is not sent to external threat-intelligence "
            "providers (privacy control) and public reputation data would not apply to it.")


def local_name_reason(hostname: str) -> str | None:
    hostname = hostname.rstrip(".").lower()
    for suffix in LOCAL_ONLY_SUFFIXES:
        if hostname == suffix or hostname.endswith("." + suffix):
            kind = "a local-only name" if hostname == suffix else f"a local-only name (.{suffix})"
            return (f"{hostname} is {kind}. It is not sent to external "
                    "threat-intelligence providers (privacy control) and public reputation "
                    "data would not apply to it.")
    return None


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    candidate = value[1:-1] if value.startswith("[") and value.endswith("]") else value
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped  # ::ffff:a.b.c.d is the IPv4 address a.b.c.d
    return address


def _encode_domain(value: str) -> str:
    """Lower-case and IDNA-encode a domain; raise InvalidIndicator if it is not valid."""
    value = value.strip().rstrip(".")
    if not value:
        raise InvalidIndicator("Empty domain name")
    try:
        if value.isascii():
            ascii_name = value.lower()
        elif _idna is not None:
            ascii_name = _idna.encode(value, uts46=True).decode("ascii").lower()
        else:  # pragma: no cover
            ascii_name = value.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError) as exc:  # idna.IDNAError subclasses UnicodeError
        raise InvalidIndicator("Domain name could not be IDNA-encoded") from exc
    return ascii_name


def _classify_host(host: str) -> tuple[str, str | None]:
    """Normalize a URL host. Returns (normalized_host, not_applicable_reason)."""
    address = _parse_ip(host)
    if address is not None:
        return str(address), ip_not_applicable_reason(address)
    reason = local_name_reason(host)
    ascii_host = _encode_domain(host)
    reason = reason or local_name_reason(ascii_host)
    if reason is None and not _DOMAIN_RE.fullmatch(ascii_host):
        raise InvalidIndicator("URL host is not a valid public domain name or IP address")
    return ascii_host, reason


def _normalize_url(value: str, defanged: bool) -> Indicator:
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise InvalidIndicator("Malformed URL") from exc
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise InvalidIndicator("Only http:// and https:// URLs can be looked up")
    raw_host = parts.hostname
    if not raw_host:
        raise InvalidIndicator("URL has no host")
    host, reason = _classify_host(raw_host)
    netloc_host = f"[{host}]" if ":" in host else host
    userinfo = parts.netloc.rpartition("@")[0]
    netloc = (userinfo + "@" if userinfo else "") + netloc_host + (f":{port}" if port is not None else "")
    # Path and query are kept verbatim (providers such as URLhaus match URLs exactly). The
    # fragment is dropped: browsers never send it to servers, and it can hold client-side tokens.
    normalized = urlunsplit((scheme, netloc, parts.path, parts.query, ""))
    if len(normalized) > MAX_INDICATOR_LENGTH:
        raise InvalidIndicator(f"Normalized URL is longer than {MAX_INDICATOR_LENGTH} characters")
    return Indicator(value=normalized, type="url", defanged_input=defanged,
                     applicable=reason is None, reason=reason, host=host)


def normalize_indicator(raw: str) -> Indicator:
    """Classify and normalize one indicator. Raises InvalidIndicator for unsupported input."""
    if not isinstance(raw, str):
        raise InvalidIndicator("Indicator must be a string")
    stripped = raw.strip().strip("\"'<>").strip()
    if not stripped:
        raise InvalidIndicator("Indicator is empty")
    if len(stripped) > MAX_INDICATOR_LENGTH:
        raise InvalidIndicator(f"Indicator is longer than {MAX_INDICATOR_LENGTH} characters")
    value = refang(stripped)
    defanged = value != stripped
    if _WHITESPACE_OR_CONTROL.search(value):
        raise InvalidIndicator("Indicator must not contain whitespace or control characters")

    # File hashes
    if _HASH_RE.fullmatch(value) and len(value) in HASH_LENGTHS:
        return Indicator(value=value.lower(), type="file_hash", subtype=HASH_LENGTHS[len(value)],
                         defanged_input=defanged)

    # IP addresses
    address = _parse_ip(value)
    if address is not None:
        reason = ip_not_applicable_reason(address)
        return Indicator(value=str(address), type="ip_address", subtype=f"ipv{address.version}",
                         defanged_input=defanged, applicable=reason is None, reason=reason)

    # URLs
    if "://" in value:
        return _normalize_url(value, defanged)

    # Domains
    if "/" in value or "@" in value or ":" in value:
        raise InvalidIndicator("URLs must include http:// or https://; other values must be a "
                               "domain, IP address or MD5/SHA-1/SHA-256 hash")
    reason = local_name_reason(value)
    domain = _encode_domain(value)
    reason = reason or local_name_reason(domain)
    if reason is None and not _DOMAIN_RE.fullmatch(domain):
        raise InvalidIndicator("Indicator must be an http(s) URL, a domain, an IPv4/IPv6 address, "
                               "or an MD5/SHA-1/SHA-256 hash")
    return Indicator(value=domain, type="domain", defanged_input=defanged,
                     applicable=reason is None, reason=reason)
