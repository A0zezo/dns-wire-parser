# dns-wire-parser

A DNS message parser and query builder that works on the actual wire format: a 12-byte header, then
questions, then resource records. Names are length-prefixed labels ending in a zero byte, and anywhere
after the header a name can be replaced by a two-byte pointer to an earlier offset. Following those
pointers is where parsers break, so every jump is bounds-checked and a pointer that revisits an offset
raises instead of looping.

## Layout

```
dnswire/wire.py       header/question/record parsing, compressed-name reader, build_query
tests/test_wire.py    round trip, compression pointers, pointer loops, truncation, label limits
demo.py               builds a query, then parses a response that uses a compression pointer
```

## Run it

```
python3 -m pytest -q
python3 demo.py
```

## Real output

```
query bytes: 33
  id 0x1F3C  response=False  rd=True
  question www.example.com A class=1

response bytes: 80  rcode=NOERROR  ra=True
  answers: 2
  www.example.com      CNAME  ttl=300  rdata=05616c696173076578616d706c6503636f6d00 -> alias.example.com
  alias.example.com    A      ttl=300  rdata=5db8d822

  second record with a pointer: 16 bytes
  same record written out:     33 bytes
```

Tests:

```
.......                                                                  [100%]
7 passed in 0.01s
```

## What the numbers say

- The response in the demo carries a CNAME and an A record. The A record's owner name is a pointer back
  into the CNAME's target, which is 16 bytes against 33 if `alias.example.com` were written out again.
  That is the whole reason the format has pointers.
- The parsed CNAME target comes out as a normal name (`alias.example.com`), not as raw rdata, because the
  record reader decodes names for the types that hold them (NS, CNAME, PTR, MX).

## Limits

- Read-only in the useful direction: `build_query` writes a single-question query, and there is no builder
  for responses or for records with a compressed owner name.
- Name decoding uses latin-1, so non-ASCII labels come out as bytes mapped to characters rather than
  decoded as IDNA. That is fine for parsing, wrong for displaying internationalised names.
- `parse_message` ignores the additional and authority sections in the demo but does parse them; there is
  no handling of EDNS0 OPT pseudo-records beyond keeping their rdata as bytes.
- No message-size or name-length attack hardening beyond the pointer-loop check and the 255-byte encode
  limit.
