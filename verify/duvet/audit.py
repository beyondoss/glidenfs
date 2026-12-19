"""Audit Duvet's NFS inputs and links. This does not run the server."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib
from xml.etree import ElementTree

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT / "target/duvet"
EDITOR = "https://www.rfc-editor.org/"
SOURCES = {
    "rfc8881.txt": "3b7750c792f5e507cd69289cd1132034aed5ceadc03f5ddf24779426ea42474d",
    "rfc8881.xml": "9c75596fe9d2462f8c160248484aa396dd85f0a3c51de08548d8c641566a3669",
    "rfc5662.txt": "4aad9353b73e3904875aa2f7834c0a294cdb505609daebd92b7f5b441e32f7c7",
    "rfc8178.txt": "3c4cc4839d5800c436f7d77dc639ee556fa4492c983ca8835b775d72476abd23",
    "rfc8434.txt": "7c30183f31838c69929052f13092886f08018a45e8426001d26bd12a4eb54526",
}
ERRATA = "75b9a796763326c69463fddeed107fe81203315a01be5273f5d6aee79a377a30"
KEYWORD = re.compile(rb"\b(?:MUST|SHALL|REQUIRED|MAY|OPTIONAL|SHOULD|RECOMMENDED)\b")
SECTION = "rfc8881.txt#section-9.7"
# Hash the sorted source spans and levels, independent of report ordering.
INVENTORY = "90c6260d550557dc56cc21fbe160f9d0115c92c179e8cbf5f6a8e630bffa9497"
LINKS = "8376e0dade307fbefbed60b000d1a4065af4ba7914ed6acb0312c26b26a8e207"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def fetch(name, refresh=False):
    path = OUT / "inputs" / name
    if refresh or not path.exists():
        url = EDITOR + (name if name == "errata.json" else "rfc/" + name)
        data = subprocess.check_output(["curl", "-fsSL", "--max-time", "90", url])
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
    return path.read_bytes()


def prepare(run, refresh):
    for name, digest in SOURCES.items():
        data = fetch(name, refresh)
        require(sha256(data).hexdigest() == digest, f"unreviewed source {name}")
        (run / name).write_bytes(data)

    # Keep the predecessor's errata visible. Never patch 8881 with 5661 text.
    keys = ("doc-id", "errata_id", "errata_status_code", "section",
            "orig_text", "correct_text", "notes")
    rows = sorted([[row[key] for key in keys] for row in json.loads(fetch("errata.json", refresh))
                   if row["doc-id"] in {"RFC5661", "RFC5662", "RFC8178", "RFC8434", "RFC8881"}])
    (run / "errata.json").write_text(json.dumps([dict(zip(keys, row)) for row in rows], indent=2))
    require(sha256(json.dumps(rows).encode()).hexdigest() == ERRATA, "review changed errata.json")
    source = run / "rfc8881.txt"
    original = text = source.read_text()
    fixes = {}
    for doc, eid, status, _, old, new, _ in rows:
        if doc == "RFC8881" and status == "Verified":
            old, new = (s.strip().replace("\r", "") for s in (old, new))
            require(text.count(old) == 1, f"ambiguous EID {eid}")
            text = text.replace(old, new)
            fixes[old] = new
    source.write_text(text)
    # Duvet collapses repeated sentences onto their first occurrence.
    # Supply field context from pinned line spans, including unkeyed rules.
    lines = original.split("\n")
    with (run / "supplement.toml").open("w") as out:
        for row in (HERE / "supplements.txt").read_text().splitlines():
            if not row or row.startswith("#"):
                continue
            section, level, start, end = row.split()
            quote = "\n".join(lines[int(start)-1:int(end)]).strip()
            if start == "23448":
                quote = quote[quote.index("The value of share_deny"):]
            if start == "26321":
                quote = quote[:quote.index("  If,")]
            for old, new in fixes.items():
                quote = quote.replace(old, new)
            require(text.count(quote) == 1, f"ambiguous supplement {start}")
            print(f'[[spec]]\ntarget = "rfc8881.txt#section-{section}"\n'
                  f'level = "{level}"\nquote = {json.dumps(quote)}', file=out)
    (run / ".duvet").mkdir()
    shutil.copy(HERE / "config.toml", run / ".duvet")
    for src in (ROOT / "crates").rglob("*.rs"):
        dst = run / src.relative_to(ROOT)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(src, dst)


def check_xdr(xml, xdr):
    # RFC 5662 marks embedded XDR with /// and rpcgen passthrough with %.
    raw = "\n".join(line.partition("///")[2] for line in xdr.splitlines()
                    if line.lstrip().startswith("///"))
    raw = re.sub(r"(?m)^[ \t]*%", "", raw)
    published = "\n".join("".join(node.itertext()) for node in xml.iter("sourcecode"))
    numbers = {}
    for prefix in ("nfs_", "nfs_cb_"):
        for suffix in ("opnum4", "argop4", "resop4"):
            name = prefix + suffix
            pattern = rf"(?:enum|union) {name}\s[^}}]+\}};"
            left, right = (re.findall(pattern, source) for source in (published, raw))
            require(len(left) == len(right) == 1 and left[0].split() == right[0].split(),
                    f"RFC 8881 and RFC 5662 differ for {name}")
            if suffix == "opnum4":
                used = set()
                for op, value in re.findall(r"OP_(\w+)\s*=\s*(\d+)", right[0]):
                    require(op not in numbers and int(value) not in used, f"duplicate {name} {op}")
                    require(op.startswith("CB_") == (prefix == "nfs_cb_"), f"wrong channel {op}")
                    numbers[op] = value
                    used.add(int(value))
    return numbers


def check_operations(run):
    # Duvet flattens table cells and cannot infer XDR declarations.
    xml = ElementTree.parse(run / "rfc8881.xml")
    with (run / "structure.tsv").open("w") as out:
        for node in xml.iter():
            if node.tag in {"section", "t", "sourcecode", "artwork", "table", "dt"} and "pn" in node.attrib:
                content = node.find("name") if node.tag == "section" else node
                print(node.attrib["pn"], node.tag, node.get("type", ""),
                      " ".join("".join(content.itertext()).split()), sep="\t", file=out)

    numbers = check_xdr(xml, (run / "rfc5662.txt").read_text())
    sections = {s.get("anchor"): s.get("pn").removeprefix("section-")
                for s in xml.iter("section") if s.get("anchor")}
    headings = []
    for node in xml.iter("section"):
        if re.fullmatch(r"section-(18|20)\.\d+", node.get("pn")):
            match = re.match(r"Operation (\d+): (\w+)", node.findtext("name"))
            require(match and node.get("anchor") == "OP_" + match[2], "bad operation heading")
            headings.append((match[2], match[1]))

    operations, retired = [], set()
    for number in (16, 17):
        for row in xml.findall(f".//table[@pn='table-{number}']/tbody/tr"):
            name, status, feature, definition = [" ".join("".join(c.itertext()).split()) for c in row]
            require(name.startswith("CB_") == (number == 17), f"wrong operation table {name}")
            refs = row[3].findall("xref")
            if status == "MNI":
                require(definition == "N/A" and not refs, f"retired definition {name}")
                retired.add(name)
            else:
                require(refs and refs[0].get("target") == "OP_" + name, f"wrong definition {name}")
                for ref in refs:
                    section = sections.get(ref.get("target"))
                    require(section and ref.get("derivedContent") == "Section " + section,
                            f"bad definition reference {name}")
                definition = ",".join(sections[x.get("target")] for x in refs)
            operations.append((name, status, numbers[name], feature or "-", definition))

    require(sorted(headings) == sorted((op, n) for op, n in numbers.items() if op not in retired),
            "operation headings differ from XDR opcodes")
    require(set(numbers) == {row[0] for row in operations} | {"ILLEGAL", "CB_ILLEGAL"},
            "XDR operation names differ from the operation tables")
    inventory = (HERE.parent / "operations.tsv").read_text().splitlines()
    require(sorted(operations) == sorted(tuple(line.split("\t")) for line in inventory),
            "operation inventory differs from RFC 8881 tables 16 and 17")


def audit(run):
    report = json.loads((run / "report.json").read_bytes())
    require(report["version"] == "2.0", "expected Duvet JSON v2")
    src = {k.split("#")[-1]: v for k, v in report["sources"].items()}
    ann = {k.split("#")[-1]: v for k, v in report["annotations"].items()}
    inputs = {key: row["file_name"] for key, row in src["inline"].items()}
    require(sorted(inputs.values()) == sorted(p for p in SOURCES if p.endswith(".txt")),
            "wrong report inputs")
    texts = {name: (run / name).read_bytes() for name in inputs.values()}
    for key, name in inputs.items():
        require(src["inline"][key]["contents"].encode() == texts[name], f"wrong report text {name}")

    # A Duvet reference may be partial, fuzzy, TODO or an exception. Only
    # credit exact, full implementation and test annotations separately.
    inventory, links, rows = [], [], []
    credited = set()
    matched = {name: bytearray(len(text)) for name, text in texts.items()}
    missing = 0
    for req in ann["requirement"].values():
        origin = req["origin"]
        name = inputs[origin["src"]]
        ranges = [(r["start"], r["end"]) for r in origin["ranges"]]
        require(any(a < b for a, b in ranges), "empty requirement")
        inventory.append((name, req["level"], ranges))
        for left, right in ranges:
            require(0 <= left <= right <= len(texts[name]), "bad origin range")
            matched[name][left:right] = b"1" * (right - left)
        kinds = set()
        evidence = []
        for key, covered in req.get("coverage", {}).items():
            cite = ann["cite"][key]
            if cite["target"] != origin or covered != origin["ranges"]:
                continue
            kind = cite["type"]
            if kind not in ("CITATION", "TEST"):
                continue
            loc = cite["source"]
            path = src["linked"][loc["src"]]["file_name"]
            lines = (run / path).read_text().splitlines()
            i = loc["line"] - 1
            require(0 <= i < len(lines) and lines[i].strip().startswith("//="), "missing annotation")
            quote = []
            while i < len(lines) and lines[i].strip().startswith(("//=", "//#")):
                if lines[i].strip().startswith("//#"):
                    quote.extend(lines[i].strip()[3:].split())
                i += 1
            words = " ".join(texts[name][lo:hi].decode() for lo, hi in ranges).split()
            require(quote == words, f"inexact quote in {path}:{loc['line']}")
            require(i < len(lines) and lines[i].strip(), "no adjacent source")
            credited.add(key)
            links.append((name, ranges, kind, path, lines[i].strip()))
            evidence.append(f"{kind} {path}:{loc['line']}")
            kinds.add(kind)
        missing += kinds != {"CITATION", "TEST"}
        rows.append((name, ranges[0][0], req["level"], ", ".join(sorted(evidence)) or "UNPAIRED"))

    def fingerprint(items):
        return sha256(json.dumps(sorted(items)).encode()).hexdigest()

    with (run / "links.tsv").open("w") as out:
        for row in sorted(rows):
            print(*row, sep="\t", file=out)
    require(fingerprint(inventory) == INVENTORY, f"review changed inventory {fingerprint(inventory)}")
    require(fingerprint(links) == LINKS, f"review changed links {fingerprint(links)}")
    require(credited == set(ann["cite"]), "uncredited Duvet annotations")
    check_keywords(run, texts, matched)
    print(f"{len(inventory)} Duvet rows, {len(inventory)-missing} exact link pairs, {missing} unpaired")
    return missing


def check_keywords(run, texts, matched):
    total = gaps = 0
    with (run / "unmatched.tsv").open("w") as out:
        for name, text in sorted(texts.items()):
            for m in KEYWORD.finditer(text):
                total += 1
                if not all(matched[name][m.start():m.end()]):
                    line = text.count(b"\n", 0, m.start()) + 1
                    print(name, line, m.start(), m.group().decode(), sep="\t", file=out)
                    gaps += 1
    print(f"{gaps}/{total} keyword occurrences outside requirement spans")
    require((total, gaps) == (1449, 57), "review keyword differences")


def report(run):
    duvet = OUT / "tools/bin/duvet"
    subprocess.run([duvet, "report", "--json-v2", "report.json"], cwd=run, check=True)
    missing = audit(run)
    with (run / "share-query.log").open("w") as log:
        subprocess.run([duvet, "query", "-c", "implementation,test", "-s", SECTION],
                       cwd=run, stdout=log, stderr=log, check=True)
    return missing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh", action="store_true", help="redownload standards and errata")
    parser.add_argument("--strict", action="store_true", help="fail on any unpaired requirement")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    tools = OUT / "tools"
    if not (tools / "bin/duvet").is_file():
        subprocess.run(["cargo", "install", "--locked", "--root", tools,
                        "--version", "=0.4.3", "duvet"], check=True)
    installed = tomllib.loads((tools / ".crates.toml").read_text())["v1"]
    package = "duvet 0.4.3 (registry+https://github.com/rust-lang/crates.io-index)"
    require(installed.get(package) == ["duvet"],
            "expected Duvet 0.4.3 under target/duvet/tools")
    run = Path(tempfile.mkdtemp(prefix="run-", dir=OUT))
    print(f"Duvet artifacts in {run}", flush=True)
    (run / "tool.sha256").write_text(sha256((tools / "bin/duvet").read_bytes()).hexdigest() + "\n")
    prepare(run, args.refresh)
    check_operations(run)
    missing = report(run)
    if args.strict and missing:
        raise SystemExit(f"unpaired Duvet requirements: {missing}")
    print(f"Checked source links for {SECTION}. Server conformance remains open.")


if __name__ == "__main__":
    main()
