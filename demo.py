"""Build a query, parse it back, then parse a response that uses name compression."""
import struct

from dnswire import build_query, parse_message

query = build_query("www.example.com", qtype=1, identifier=0x1F3C)
parsed = parse_message(query)
print(f"query bytes: {len(query)}")
print(f"  id 0x{parsed.id:04X}  response={parsed.is_response}  rd={parsed.recursion_desired}")
for question in parsed.questions:
    print(f"  question {question.name} {question.type_name} class={question.qclass}")

# a response: header, the question echoed, then a CNAME and an A record whose owner name is a pointer
header = struct.pack(">HHHHHH", 0x1F3C, 0x8180, 1, 2, 0, 0)
qname = b"\x03www\x07example\x03com\x00"
question = qname + struct.pack(">HH", 1, 1)
pointer_to_question = struct.pack(">H", 0xC000 | 12)
cname = pointer_to_question + struct.pack(">HHIH", 5, 1, 300, 0)  # placeholder, fixed below
target = b"\x05alias\x07example\x03com\x00"
cname = pointer_to_question + struct.pack(">HHIH", 5, 1, 300, len(target)) + target
# owner name: pointer to the CNAME target inside the answer section (offset of "alias")
alias_offset = 12 + len(question) + 2 + 10
a_record = struct.pack(">H", 0xC000 | alias_offset) + struct.pack(">HHIH", 1, 1, 300, 4) + bytes([93, 184, 216, 34])
response = header + question + cname + a_record

parsed = parse_message(response)
print()
print(f"response bytes: {len(response)}  rcode={parsed.rcode_name}  ra={parsed.recursion_available}")
print(f"  answers: {len(parsed.answers)}")
for record in parsed.answers:
    extra = f" -> {record.target}" if record.target else ""
    print(f"  {record.name:<20} {record.type_name:<6} ttl={record.ttl:<4} rdata={record.rdata.hex()}{extra}")

# the compression pointer is what makes the second record 14 bytes instead of 31
uncompressed = b"\x05alias\x07example\x03com\x00" + struct.pack(">HHIH", 1, 1, 300, 4) + bytes([93, 184, 216, 34])
print()
print(f"  second record with a pointer: {len(a_record)} bytes")
print(f"  same record written out:     {len(uncompressed)} bytes")
