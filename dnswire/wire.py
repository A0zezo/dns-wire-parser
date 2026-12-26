"""Parse and build DNS wire-format messages.

A DNS message is a 12-byte header, then questions, then resource records. Names are length-prefixed
labels ending in a zero byte, and anywhere after the header a name can instead be a two-byte pointer to
an earlier offset, which is how the format avoids repeating `example.com` in every record. Parsing has
to follow those pointers without looping forever, so every jump is bounds-checked.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV"}
CLASSES = {1: "IN", 3: "CH", 4: "HS"}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

_HEADER = struct.Struct(">HHHHHH")


class DNSFormatError(ValueError):
    pass


@dataclass
class Question:
    name: str
    qtype: int
    qclass: int

    @property
    def type_name(self) -> str:
        return TYPES.get(self.qtype, f"TYPE{self.qtype}")


@dataclass
class Record:
    name: str
    rtype: int
    rclass: int
    ttl: int
    rdata: bytes
    target: str | None = None          # decoded name for CNAME, NS, PTR and MX

    @property
    def type_name(self) -> str:
        return TYPES.get(self.rtype, f"TYPE{self.rtype}")


@dataclass
class Message:
    id: int
    flags: int
    questions: list = field(default_factory=list)
    answers: list = field(default_factory=list)
    authorities: list = field(default_factory=list)
    additionals: list = field(default_factory=list)

    @property
    def is_response(self) -> bool:
        return bool(self.flags & 0x8000)

    @property
    def recursion_desired(self) -> bool:
        return bool(self.flags & 0x0100)

    @property
    def recursion_available(self) -> bool:
        return bool(self.flags & 0x0080)

    @property
    def truncated(self) -> bool:
        return bool(self.flags & 0x0200)

    @property
    def rcode(self) -> int:
        return self.flags & 0x000F

    @property
    def rcode_name(self) -> str:
        return RCODES.get(self.rcode, f"RCODE{self.rcode}")


def read_name(data: bytes, offset: int):
    """Read a possibly-compressed name. Returns (name, offset just past the name)."""
    labels = []
    position = offset
    jumped = False
    end = offset
    seen = set()
    while True:
        if position >= len(data):
            raise DNSFormatError("name runs past the end of the message")
        length = data[position]
        if length == 0:
            position += 1
            if not jumped:
                end = position
            break
        if length & 0xC0 == 0xC0:
            if position + 1 >= len(data):
                raise DNSFormatError("truncated compression pointer")
            pointer = ((length & 0x3F) << 8) | data[position + 1]
            if pointer >= len(data):
                raise DNSFormatError(f"compression pointer {pointer} is outside the message")
            if pointer in seen:
                raise DNSFormatError("compression pointer loop")
            seen.add(pointer)
            if not jumped:
                end = position + 2
            position = pointer
            jumped = True
            continue
        if length > 63:
            raise DNSFormatError(f"label length {length} is impossible")
        position += 1
        if position + length > len(data):
            raise DNSFormatError("label runs past the end of the message")
        labels.append(data[position:position + length].decode("latin-1"))
        position += length
    return ".".join(labels), end


def _encode_name(name: str) -> bytes:
    if not name or name == ".":
        return b"\x00"
    out = bytearray()
    for label in name.rstrip(".").split("."):
        encoded = label.encode("latin-1")
        if not encoded:
            raise DNSFormatError("empty label in name")
        if len(encoded) > 63:
            raise DNSFormatError(f"label {label!r} is longer than 63 bytes")
        out.append(len(encoded))
        out += encoded
    out.append(0)
    if len(out) > 255:
        raise DNSFormatError("name is longer than 255 bytes")
    return bytes(out)


def _read_record(data: bytes, offset: int):
    name, position = read_name(data, offset)
    if position + 10 > len(data):
        raise DNSFormatError("record header runs past the end of the message")
    rtype, rclass, ttl, length = struct.unpack(">HHIH", data[position:position + 10])
    position += 10
    if position + length > len(data):
        raise DNSFormatError("record data runs past the end of the message")
    rdata = data[position:position + length]
    target = None
    if rtype in (2, 5, 12):
        target, _ = read_name(data, position)
    elif rtype == 15 and length > 2:
        target, _ = read_name(data, position + 2)
    return Record(name, rtype, rclass, ttl, rdata, target), position + length


def parse_message(data: bytes) -> Message:
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    payload = bytes(data)
    if len(payload) < 12:
        raise DNSFormatError("message is shorter than the 12-byte header")
    identifier, flags, qdcount, ancount, nscount, arcount = _HEADER.unpack(payload[:12])
    position = 12
    questions = []
    for _ in range(qdcount):
        name, position = read_name(payload, position)
        if position + 4 > len(payload):
            raise DNSFormatError("question runs past the end of the message")
        qtype, qclass = struct.unpack(">HH", payload[position:position + 4])
        position += 4
        questions.append(Question(name, qtype, qclass))
    sections = []
    for count in (ancount, nscount, arcount):
        records = []
        for _ in range(count):
            record, position = _read_record(payload, position)
            records.append(record)
        sections.append(records)
    return Message(identifier, flags, questions, *sections)


def build_query(name: str, qtype: int = 1, identifier: int = 0x1234, recursion: bool = True) -> bytes:
    if not 0 <= identifier <= 0xFFFF:
        raise ValueError("identifier must fit in 16 bits")
    flags = 0x0100 if recursion else 0x0000
    header = _HEADER.pack(identifier, flags, 1, 0, 0, 0)
    return header + _encode_name(name) + struct.pack(">HH", qtype, 1)
