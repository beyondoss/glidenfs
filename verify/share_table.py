"""Regenerate the base OPEN status matrix from RFC 8881 §9.7 and RFC 5662."""
from hashlib import sha256
from pathlib import Path
import re
import sys
from xml.etree import ElementTree


def source(name, digest):
    data = (Path(sys.argv[1]) / name).read_bytes()
    if sha256(data).hexdigest() != digest:
        raise ValueError(f"unexpected {name} revision")
    return data.decode()


rfc = ElementTree.fromstring(source(
    "rfc8881.xml", "9c75596fe9d2462f8c160248484aa396dd85f0a3c51de08548d8c641566a3669"))
xdr = source(
    "rfc5662.txt", "4aad9353b73e3904875aa2f7834c0a294cdb505609daebd92b7f5b441e32f7c7")


def block(number):
    return rfc.findtext(f".//sourcecode[@pn='section-9.7-{number}']")


mask = r"const (OPEN4_SHARE_(?:ACCESS|DENY)_(?:NONE|READ|WRITE|BOTH))\s*=\s*(0x\w+);"
masks = dict(re.findall(mask, block(6)))
if len(masks) != 7 or masks != dict(re.findall(mask, xdr)):
    raise ValueError("share masks disagree with the XDR")

# Extract operands rather than executing prose. The published pseudocode
# has unbalanced parentheses and a missing brace. Its success spelling
# differs from the XDR enum. Keep the branch order and both intersections.
code = block(3)
zero, = re.findall(r"if \(([\w.]+) == 0\)", code)
first, second = re.findall(r"([\w.]+) & ([\w.]+)", code)
if code.count("||") != 1:
    raise ValueError("expected disjunction")
statuses = dict(re.findall(r"///\s+(NFS4\w+)\s*=\s*(\d+),", xdr))
invalid, denied, ok = (int(statuses[name.replace("NFS4ERR_OK", "NFS4_OK")])
                       for name in re.findall(r"return \((\w+)\)", code))


def status(held, request):
    values = {"file_state.access": held[0], "file_state.deny": held[1],
              "request.access": request[0], "request.deny": request[1]}
    if values[zero] == 0:
        return invalid
    if any(values[x] & values[y] for x, y in (first, second)):
        return denied
    return ok


bits = sorted({int(value, 16) for value in masks.values()})
pairs = [(a, d) for a in bits for d in bits]
print("[")
for held in pairs:
    print("    [" + ", ".join(str(status(held, req)) for req in pairs) + "],")
print("]")
