"""Public API for dns_record_kit.

Only the names listed in __all__ are part of the supported surface.
"""

from .core import (
    ValidationError,
    RecordType,
    validate,
    validate_a,
    validate_aaaa,
    validate_mx,
    validate_txt,
    validate_srv,
    validate_cname,
    validate_soa,
)

__all__ = [
    "ValidationError",
    "RecordType",
    "validate",
    "validate_a",
    "validate_aaaa",
    "validate_mx",
    "validate_txt",
    "validate_srv",
    "validate_cname",
    "validate_soa",
]
