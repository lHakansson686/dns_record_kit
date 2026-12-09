# dns_record_kit

Validate the syntax and field values of A, AAAA, MX, TXT, SRV, CNAME, and SOA resource records using only the Python standard library.

```python
from dns_record_kit import RecordType, ValidationError, validate

validate(RecordType.A, "192.0.2.1")
validate(RecordType.AAAA, "2001:db8::1")
validate(RecordType.MX, 10, "mail.example.net")
validate(RecordType.TXT, ["v=spf1 -all"])
validate(RecordType.SRV, 10, 60, 5060, "sip.example.net")
validate(RecordType.CNAME, "target.example.net")
validate(RecordType.SOA, "ns1.example.net", "hostmaster.example.net", 2024010101, 7200, 3600, 1209600, 3600)

try:
    validate(RecordType.A, "999.0.0.1")
except ValidationError as exc:
    print(exc)  # address is not a valid IPv4 address: '999.0.0.1'
```

Each record type also has a dedicated function: `validate_a`, `validate_aaaa`, `validate_mx`, `validate_txt`, `validate_srv`, `validate_cname`, and `validate_soa`. They take the rdata fields positionally in the order shown above and return `None` on success, raising `ValidationError` on failure. `validate` is a thin dispatcher over those functions; it exists so that code holding a `RecordType` does not need its own dispatch table.

## Why this exists

Zone file editors and provisioning scripts routinely accept records that an authoritative nameserver will reject or, worse, silently mangle. The failure mode is not a crash but a record that never resolves, which is expensive to debug. This library checks the field values before they reach a zone file.

The trade-off is strictness versus presentation flexibility. Numeric fields are checked against their wire ranges (unsigned 16-bit for MX preference and SRV fields, unsigned 32-bit for SOA timers), IPv4 addresses are parsed with `ipaddress.IPv4Address` so that leading zeros and out-of-range octets are rejected, and domain names are checked label by label. On the other hand, whitespace around MX and SRV fields is not the library's concern, and TXT chunks are accepted as a list of strings rather than a pre-quoted presentation string, because quoting is a parser concern. If you have already parsed a zone file, the values you pass here are the values you want checked.

## The awkward edge

A TXT record is a sequence of character-strings, not one string. Each chunk is limited to 255 bytes, and a long value must be split by the caller. `validate_txt(["a" * 256])` raises, while `validate_txt(["a" * 255, "b"])` passes. The library does not split for you, because the split points are part of the record's identity and silently re-chunking would change the rdata.

Similarly, an MX or SRV target of `"."` is accepted as the RFC 7505 / RFC 2782 null target, but any other single dot, and the empty string, are rejected.

## Design notes

The window stores values eagerly rather than keeping running aggregates. Running
sums drift with floating point over long streams, and recomputing from a small
buffer is cheap enough that the drift is not worth the speed.

## Performance

The window keeps a bounded buffer, so `push` is constant time and memory does not
grow with the length of the stream. `peak` and `trough` are linear in the window
size, which is the trade that keeps `push` cheap.

## Contributing

Issues and pull requests are welcome. Please keep the dependency list empty —
that constraint is the point of the project, not an oversight.

