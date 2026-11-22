"""Syntax and field-value validation for common DNS resource records.

The validator is deliberately strict about the wire-level constraints that
matter for an authoritative server: length limits, numeric ranges, and the
distinction between an IPv4 address and an IPv6 address.  It is deliberately
permissive about presentation formatting (whitespace around MX/SRV fields,
quoted TXT chunks) because those are normalized by the parser before they
reach a zone file.

Design decision: validate() dispatches on a RecordType enum rather than on a
string.  Enum members are hashable and typo-proof; a typo in a string record
type would silently fall through to a generic error, whereas a typo in an enum
member is an AttributeError at the call site.
"""

from __future__ import annotations

import enum
import ipaddress
import re
from typing import List, Tuple


class ValidationError(ValueError):
    """Raised when a resource record fails validation.

    Subclasses ValueError so callers that already catch ValueError keep
    working, while callers that want to distinguish DNS validation failures
    can catch ValidationError specifically.
    """


class RecordType(enum.Enum):
    """The record types this library knows how to validate."""

    A = "A"
    AAAA = "AAAA"
    MX = "MX"
    TXT = "TXT"
    SRV = "SRV"
    CNAME = "CNAME"
    SOA = "SOA"


# A DNS label may contain letters, digits, and hyphens.  It must not start or
# end with a hyphen.  Underscores appear in service labels (e.g. _sip._tcp) and
# are accepted here because SRV owners routinely use them; the RFC 1035 host
# grammar is narrower than what real zones contain.
_LABEL_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$")

# TXT character-string: up to 255 bytes.  We accept printable ASCII plus
# space; control characters are rejected because they cannot be represented
# in a zone file without escaping, and escaping is a presentation concern.
_TXT_CHUNK_MAX = 255

_SRV_WEIGHT_MAX = 65535
_SRV_PORT_MAX = 65535
_MX_PREF_MAX = 65535

# SOA refresh/retry/expire/minimum are unsigned 32-bit fields on the wire.
_UINT32_MAX = 4294967295


def _check_name(value: str, field: str = "name") -> None:
    """Validate a domain name in presentation form.

    The name must be non-empty, at most 255 bytes in wire form (which we
    approximate by length in characters after stripping the trailing dot),
    and every label must satisfy _LABEL_RE.  A trailing dot is allowed and
    ignored; a leading dot is not.
    """
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string, got {type(value).__name__}")
    if value == "":
        raise ValidationError(f"{field} must not be empty")
    # A single trailing dot is the canonical root marker; strip exactly one.
    if value.endswith("."):
        value = value[:-1]
    if value == "":
        raise ValidationError(f"{field} must not be the root alone")
    if len(value) > 253:
        raise ValidationError(f"{field} exceeds 253 characters")
    if value.startswith(".") or ".." in value:
        raise ValidationError(f"{field} contains an empty label")
    for label in value.split("."):
        if not _LABEL_RE.match(label):
            raise ValidationError(f"{field} label {label!r} is not a valid DNS label")


def _check_ipv4(value: str, field: str = "address") -> None:
    """Validate a dotted-quad IPv4 address.

    ipaddress.IPv4Address is stricter than the RFC 1035 dotted-decimal form
    (it rejects leading zeros and octal-looking octets), which is what we
    want: an A record whose value is 010.0.0.1 is almost always a bug.
    """
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string, got {type(value).__name__}")
    try:
        ipaddress.IPv4Address(value)
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ValidationError(f"{field} is not a valid IPv4 address: {value!r}") from exc


def _check_ipv6(value: str, field: str = "address") -> None:
    """Validate an IPv6 address.

    The value may contain a zone id (fe80::1%eth0) on some platforms; we
    reject it because a zone id has no meaning in a DNS record.
    """
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string, got {type(value).__name__}")
    if "%" in value:
        raise ValidationError(f"{field} must not contain a zone id: {value!r}")
    try:
        ipaddress.IPv6Address(value)
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ValidationError(f"{field} is not a valid IPv6 address: {value!r}") from exc


def _check_uint16(value: int, field: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{field} must be an integer, got {type(value).__name__}")
    if not 0 <= value <= 65535:
        raise ValidationError(f"{field} must be between 0 and 65535, got {value}")


def _check_uint32(value: int, field: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{field} must be an integer, got {type(value).__name__}")
    if not 0 <= value <= _UINT32_MAX:
        raise ValidationError(f"{field} must be between 0 and {_UINT32_MAX}, got {value}")


def validate_a(address: str) -> None:
    """Validate an A record address.

    Returns None on success and raises ValidationError on failure, so the
    function can be used as a guard clause without allocating a result.
    """
    _check_ipv4(address)


def validate_aaaa(address: str) -> None:
    """Validate an AAAA record address."""
    _check_ipv6(address)


def validate_mx(preference: int, exchange: str) -> None:
    """Validate an MX record.

    The exchange must be a domain name.  The root (a single dot) is accepted
    as the null MX convention, but the string "." is normalized before the
    name check so it does not trip the empty-label rule.
    """
    _check_uint16(preference, "preference")
    if exchange == ".":
        return
    _check_name(exchange, "exchange")


def _check_txt_chunk(chunk: str) -> None:
    if not isinstance(chunk, str):
        raise ValidationError(f"TXT chunk must be a string, got {type(chunk).__name__}")
    encoded = chunk.encode("utf-8")
    if len(encoded) > _TXT_CHUNK_MAX:
        raise ValidationError(
            f"TXT chunk exceeds {_TXT_CHUNK_MAX} bytes (got {len(encoded)})"
        )
    for ch in chunk:
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            raise ValidationError(
                "TXT chunk must not contain control characters"
            )


def validate_txt(chunks: List[str]) -> None:
    """Validate a TXT record.

    A TXT record is a sequence of character-strings.  Each chunk is limited to
    255 bytes on the wire.  An empty sequence is rejected: a TXT record with
    no character-strings is legal on the wire but useless, and rejecting it
    catches the common bug of an empty rdata list.
    """
    if not isinstance(chunks, (list, tuple)):
        raise ValidationError("TXT chunks must be a list or tuple of strings")
    if len(chunks) == 0:
        raise ValidationError("TXT record must contain at least one chunk")
    for chunk in chunks:
        _check_txt_chunk(chunk)


def validate_srv(priority: int, weight: int, port: int, target: str) -> None:
    """Validate an SRV record.

    All three numeric fields are unsigned 16-bit values.  The target must be
    a domain name; a target of "." means the service is decidedly not
    available at this domain and is accepted.
    """
    _check_uint16(priority, "priority")
    _check_uint16(weight, "weight")
    _check_uint16(port, "port")
    if target == ".":
        return
    _check_name(target, "target")


def validate_cname(target: str) -> None:
    """Validate a CNAME record.

    The target must be a domain name.  A CNAME cannot point at itself, but
    detecting that requires knowing the owner name, which is not part of the
    rdata; that check belongs to the zone-level validator, not here.
    """
    _check_name(target, "target")


def validate_soa(
    mname: str,
    rname: str,
    serial: int,
    refresh: int,
    retry: int,
    expire: int,
    minimum: int,
) -> None:
    """Validate an SOA record.

    mname is the primary nameserver, rname is the responsible mailbox in DNS
    form (dots instead of @).  All five numeric fields are unsigned 32-bit
    values.  We do not enforce the RFC 1912 recommendation that refresh be
    positive; a zero refresh is unusual but not invalid.
    """
    _check_name(mname, "mname")
    _check_name(rname, "rname")
    _check_uint32(serial, "serial")
    _check_uint32(refresh, "refresh")
    _check_uint32(retry, "retry")
    _check_uint32(expire, "expire")
    _check_uint32(minimum, "minimum")


def validate(record_type: RecordType, *fields) -> None:
    """Dispatch validation to the handler for *record_type*.

    Fields are passed positionally in the order the corresponding handler
    expects.  A wrong arity raises ValidationError rather than TypeError so
    that callers have a single exception type to catch.
    """
    if not isinstance(record_type, RecordType):
        raise ValidationError(
            f"record_type must be a RecordType, got {type(record_type).__name__}"
        )

    handlers = {
        RecordType.A: validate_a,
        RecordType.AAAA: validate_aaaa,
        RecordType.MX: validate_mx,
        RecordType.TXT: validate_txt,
        RecordType.SRV: validate_srv,
        RecordType.CNAME: validate_cname,
        RecordType.SOA: validate_soa,
    }
    handler = handlers[record_type]
    try:
        handler(*fields)
    except TypeError as exc:
        raise ValidationError(
            f"wrong number of fields for {record_type.value}: {exc}"
        ) from exc
