import struct

import pytest

from dnswire import DNSFormatError, build_query, parse_message, read_name


def test_query_round_trip():
    message = parse_message(build_query("example.com", qtype=28))
    assert message.id == 0x1234
    assert message.recursion_desired and not message.is_response
    assert len(message.questions) == 1
    question = message.questions[0]
    assert question.name == "example.com"
    assert question.qtype == 28 and question.type_name == "AAAA"
    assert question.qclass == 1


def test_name_compression_is_followed():
    header = struct.pack(">HHHHHH", 1, 0x8180, 1, 1, 0, 0)
    question = b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + bytes([93, 184, 216, 34])
    message = parse_message(header + question + answer)
    assert message.is_response and message.rcode == 0
    assert message.answers[0].name == "example.com"
    assert message.answers[0].rdata == bytes([93, 184, 216, 34])
    assert message.answers[0].ttl == 300


def test_cname_target_is_decoded():
    header = struct.pack(">HHHHHH", 2, 0x8180, 1, 1, 0, 0)
    question = b"\x03www\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
    rdata = b"\x05alias\xc0\x10"
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, len(rdata)) + rdata
    message = parse_message(header + question + answer)
    assert message.answers[0].type_name == "CNAME"
    assert message.answers[0].target == "alias.example.com"


def test_nxdomain_flag():
    header = struct.pack(">HHHHHH", 3, 0x8183, 1, 0, 0, 0)
    question = b"\x07missing\x03com\x00" + struct.pack(">HH", 1, 1)
    message = parse_message(header + question)
    assert message.rcode == 3 and message.rcode_name == "NXDOMAIN"


def test_read_name_pointer_loop_is_rejected():
    data = b"\xc0\x02\xc0\x00"
    with pytest.raises(DNSFormatError):
        read_name(data, 0)


def test_errors():
    with pytest.raises(DNSFormatError):
        parse_message(b"\x00\x01")
    with pytest.raises(DNSFormatError):
        parse_message(struct.pack(">HHHHHH", 1, 0, 1, 0, 0, 0))
    with pytest.raises(DNSFormatError):
        build_query("a" * 64 + ".com")
    with pytest.raises(ValueError):
        build_query("example.com", identifier=70000)
    with pytest.raises(TypeError):
        parse_message("not bytes")


def test_root_and_trailing_dot():
    assert parse_message(build_query("example.com.")).questions[0].name == "example.com"
    assert parse_message(build_query(".")).questions[0].name == ""
