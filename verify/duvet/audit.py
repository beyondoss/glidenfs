"""Audit Duvet's NFS inputs and links. Only --record starts disposable servers."""
import argparse
from collections import Counter, defaultdict
from contextlib import nullcontext
import fcntl
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib
from xml.etree import ElementTree

import citations
import commit_pilot
import doc_links
import evidence
from evidence import check_commit_pairs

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
INVENTORY = "46345ef412ac169bb560c0fef938aef2bd8d9fafcb2fa2f8b035f22ab29228b5"
LINKS = "aac63b9ac705b77de29917f11bb47343f1766cb6332ae699fa0b76bb69c13805"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def fetch(name, refresh, offline):
    path = OUT / "inputs" / name
    if refresh or not path.exists():
        require(not offline, f"incomplete Duvet cache, run mise run verify:requirements for {name}")
        url = EDITOR + (name if name == "errata.json" else "rfc/" + name)
        data = subprocess.check_output(["curl", "-fsSL", "--max-time", "90", url])
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
    return path.read_bytes()


def prepare(run, refresh, offline=False):
    for name, digest in SOURCES.items():
        data = fetch(name, refresh, offline)
        require(sha256(data).hexdigest() == digest, f"unreviewed source {name}")
        (run / name).write_bytes(data)

    # Keep the predecessor's errata visible. Never patch 8881 with 5661 text.
    keys = ("doc-id", "errata_id", "errata_status_code", "section",
            "orig_text", "correct_text", "notes")
    rows = sorted([[row[key] for key in keys] for row in json.loads(fetch("errata.json", refresh, offline))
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
            # The same sentence can describe multiple operations. Match
            # within the named subsection, never the first global hit.
            heading = re.search(rf"(?m)^{re.escape(section)}\.  ", text)
            require(heading, f"unknown supplement section {section}")
            body = re.split(r"(?m)^\d+(?:\.\d+)*\.  ", text[heading.end():], maxsplit=1)[0]
            require(body.count(quote) == 1, f"missing or ambiguous supplement {start}")
            print(f'[[spec]]\ntarget = "rfc8881.txt#section-{section}"\n'
                  f'level = "{level}"\nquote = {json.dumps(quote)}', file=out)
        # These unkeyed sentences begin or end mid-line.
        # Use reviewed byte intervals in the errata-corrected text.
        corrected = text.encode()
        for start in (*commit_pilot.COMPOUND, commit_pilot.CURRENT_STATEID,
                      commit_pilot.LOSS_PROSE, *commit_pilot.CHANNEL_PROSE, *commit_pilot.PERSIST_PROSE):
            section, end = commit_pilot.RELATED[start]
            quote = corrected[start:end].decode()
            print(f'[[spec]]\ntarget = "rfc8881.txt#section-{section}"\n'
                  f'level = "AUTO"\nquote = {json.dumps(quote)}', file=out)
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

    def declaration(name):
        pattern = rf"(?:enum|union|struct) {name}\s[^}}]+\}};"
        left, right = (re.findall(pattern, source) for source in (published, raw))
        require(len(left) == len(right) == 1 and left[0].split() == right[0].split(),
                f"RFC 8881 and RFC 5662 differ for {name}")
        return right[0]

    for name in ("COMMIT4args", "COMMIT4resok", "COMMIT4res",
                 "CREATE_SESSION4args", "CREATE_SESSION4resok", "CREATE_SESSION4res",
                 "stable_how4", "WRITE4args", "WRITE4resok", "WRITE4res"):
        declaration(name)
    flags = {"PERSIST": 1, "CONN_BACK_CHAN": 2, "CONN_RDMA": 4}
    for source in (raw, published):
        fields = re.findall(r"const CREATE_SESSION4_FLAG_(\w+)\s*=\s*(0x[0-9a-fA-F]+);", source)
        require(len(fields) == len(flags) and {k: int(v, 16) for k, v in fields} == flags,
                "unexpected CREATE_SESSION flags")
    numbers = {}
    for prefix in ("nfs_", "nfs_cb_"):
        for suffix in ("opnum4", "argop4", "resop4"):
            name = prefix + suffix
            body = declaration(name)
            if suffix == "opnum4":
                used = set()
                for op, value in re.findall(r"OP_(\w+)\s*=\s*(\d+)", body):
                    require(op not in numbers and int(value) not in used, f"duplicate {name} {op}")
                    require(op.startswith("CB_") == (prefix == "nfs_cb_"), f"wrong channel {op}")
                    numbers[op] = value
                    used.add(int(value))
    return numbers


def commit_errors(xml, xdr):
    # RFC 8881 gives both operation -> errors and the inverse mapping.
    def rows(number):
        for row in xml.findall(f".//table[@pn='table-{number}']/tbody/tr"):
            key, values = (" ".join("".join(c.itertext()).split()) for c in row)
            yield key, values.split(", ")

    allowed, = [errors for op, errors in rows(12) if op == "COMMIT"]
    inverse = [error for error, ops in rows(14) if "COMMIT" in ops]
    require(sorted(allowed) == sorted(inverse) and len(set(allowed)) == 19,
            "COMMIT error tables disagree")
    codes = dict(re.findall(r"\b(NFS4ERR_\w+)\s*=\s*(\d+)", xdr))
    require(set(commit_pilot.ERRORS) == {(name, int(codes[name])) for name in allowed},
            "COMMIT error dispositions differ from RFC tables")
    numbers = sorted(int(codes[name]) for name in allowed)
    require(len(set(numbers)) == len(allowed), "duplicate COMMIT error code")
    return str(numbers) + "\n"


def write_stability(xml, xdr):
    # Obtain allowed pairs from Table 20 without assuming enum ordering.
    enum, = re.findall(r"enum stable_how4\s*\{([^}]+)\};", xdr)
    fields = re.findall(r"(\w+)\s*=\s*(\d+)", enum)
    levels = {name: int(code) for name, code in fields}
    require(len(fields) == len(levels) == 3 and set(levels.values()) == {0, 1, 2},
            "unexpected stable_how4 values")
    table, = xml.findall(".//table[@pn='table-20']")
    require([c.text for c in table.findall("thead/tr/th")] == ["stable", "committed"],
            "Table 20 columns changed")
    seen, pairs = set(), []
    for row in table.findall("tbody/tr"):
        key, values = (" ".join("".join(c.itertext()).split()) for c in row)
        options = values.split(", ")
        require(key in levels and key not in seen and len(set(options)) == len(options)
                and set(options) <= levels.keys(), "invalid Table 20 row")
        seen.add(key)
        pairs.extend((levels[key], levels[reply]) for reply in options)
    require(seen == levels.keys() and len(pairs) == 6, "incomplete Table 20")
    return str(sorted(pairs)) + "\n"


def check_operations(run):
    # Duvet flattens table cells and cannot infer XDR declarations.
    xml = ElementTree.parse(run / "rfc8881.xml")
    xdr = (run / "rfc5662.txt").read_text()
    numbers = check_xdr(xml, xdr)
    for name, generate in (("commit-errors.in", commit_errors), ("write-stability.in", write_stability)):
        fixture = generate(xml, xdr)
        (run / name).write_text(fixture)
        require(fixture == (HERE.parent / "fixtures" / name).read_text(),
                f"regenerate fixture from {name}")
    with (run / "structure.tsv").open("w") as out:
        for node in xml.iter():
            if node.tag in {"section", "t", "sourcecode", "artwork", "table", "dt"} and "pn" in node.attrib:
                content = node.find("name") if node.tag == "section" else node
                print(node.attrib["pn"], node.tag, node.get("type", ""),
                      " ".join("".join(content.itertext()).split()), sep="\t", file=out)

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


# Pinned RFC 8881 byte offset -> (field, section TOML line).
# Identical words occur under different fields, even in the same section.
REPEATED_FIELDS = {
    1213472: ("share_access", 47),
    1213704: ("share_deny", 54),
    1306460: ("spo_must_enforce", 736),
    1307569: ("spo_must_allow", 762),
    1333887: ("ca_maxresponsesize", 355),
    1334608: ("ca_maxresponsesize_cached", 371),
    1335795: ("ca_maxoperations", 379),
    1335882: ("ca_maxoperations", 386),
    1336459: ("ca_maxrequests", 402),
    1336546: ("ca_maxrequests", 409),
    1336808: ("ca_rdma_ird", 416),
}


def repeated_field(run, section, origin, level, words, text):
    # Duvet normalizes whitespace when aligning. The generated quote
    # preserves the original line breaks, which distinguish these fields.
    file, line = origin.rsplit(":", 1)
    require(file == f".duvet/requirements/rfc8881/{section}.toml", "unexpected repeated field source")
    lines = (run / file).read_text().splitlines(keepends=True)
    block = "".join(lines[int(line)-1:])
    require(block.startswith("[[spec]]"), "missing repeated field extraction")
    spec = tomllib.loads(block.partition("\n[[spec]]")[0])["spec"][0]
    quote = spec["quote"].strip()
    require(spec["level"] == level and quote.split() == words, "changed repeated field quote")
    pattern = rb"\n *".join(re.escape(part.strip().encode()) for part in quote.splitlines())
    matches = list(re.finditer(pattern, text))
    require(len(matches) == 1 and matches[0].start() in REPEATED_FIELDS, "ambiguous repeated field")
    start, end = matches[0].span()
    field, expected_line = REPEATED_FIELDS[start]
    require(line == str(expected_line), f"wrong repeated field at {origin}")
    return start, end, field


def worklist(run, sections, texts, rows, missing):
    # Keep repeated matches distinct, including Duvet aligning several
    # different sentences to the exact same text in one section.
    spans = Counter((name, bounds) for name, bounds, *_ in rows)
    by_section = defaultdict(list)
    locations = set()
    fields = set()

    def locate(name, start, end):
        matches = [label for left, right, label in sections[name] if left <= start and end <= right]
        require(len(matches) == 1, f"ambiguous or missing section for {name} at {start}")
        return matches[0]

    definitions = Counter()
    for name, bounds, level, origin, kinds, links in sorted(rows):
        require(origin not in locations, f"duplicate extraction location {origin}")
        locations.add(origin)
        offset = bounds[0][0]
        section = locate(name, offset, bounds[-1][1])
        if name == "rfc8881.txt":
            definitions[section.removeprefix("section-")] += 1
        words = " ".join(texts[name][a:b].decode() for a, b in bounds).split()
        need = [label for kind, label in (("CITATION", "implementation"), ("TEST", "test"))
                if kind not in kinds]
        action = ("Check applicability, missing " + " and ".join(need)
                  if need else "Check behavioral evidence")
        if spans[name, bounds] > 1:
            # Retain the raw offset, origin and unpaired status. A link at
            # the shared location could otherwise cover unrelated fields.
            require(name == "rfc8881.txt" and not kinds, "ambiguous links to repeated fields")
            start, end, field = repeated_field(run, section, origin, level, words, texts[name])
            require(start not in fields and locate(name, start, end) == section, "wrong repeated field")
            fields.add(start)
            action += f". Repeated source span (`{origin}`). Field `{field}` at byte {start}"
        detail = f" {links}" if links else ""
        by_section[name, section].append((offset, f"{action}.{detail} {level}", " ".join(words)))

    require(fields == REPEATED_FIELDS.keys(), "incomplete repeated field roster")
    commit_pilot.check_sources([offset for (name, section), items in by_section.items()
                                if name == "rfc8881.txt" and section.startswith("section-18.3.")
                                for offset, _, _ in items])
    commit_pilot.check_related(locate, {bounds[0][0]: level for name, bounds, level, *_ in rows
                                        if name == "rfc8881.txt"})
    unmatched = (run / "unmatched.tsv").read_text().splitlines()
    for row in unmatched:
        name, line, pos, word = row.split("\t")
        section = locate(name, int(pos), int(pos) + len(word))
        by_section[name, section].append((int(pos), f"Check unmatched {word} on line {line}", ""))

    table, blind = [], []
    for line in (HERE.parent / "operations.tsv").read_text().splitlines():
        name, status, _, feature, refs = line.split("\t")
        count = sum(n for section, n in definitions.items()
                  if any(section == ref or section.startswith(ref + ".") for ref in refs.split(",")))
        action = "Check prose"
        if status == "MNI":
            action = "Check refusal"
        elif not count:
            action = "Read unkeyed prose"
            if status == "REQ":
                blind.append(name)
        if feature != "-":
            action += f" · {feature}"
        table.append(f"| {name} | {status} | {refs} | {count} | {action} |")

    with (run / "worklist.md").open("w") as out:
        print("# NFSv4.1 verification worklist\n", file=out)
        print(f"{len(rows)} extracted rows. {missing} missing one or both links. "
              f"{len(rows)-missing} with both links. See the separate behavioral evidence.\n", file=out)
        print(f"{len(unmatched)} unmatched keyword occurrences. "
              f"{sum(n > 1 for n in spans.values())} repeated spans.\n", file=out)
        if blind:
            print("**Read these required definitions with no extracted rules first.** "
                  + ", ".join(blind) + ".\n", file=out)
        print("Counts cover definition sections only. Check cross-cutting rules separately. "
              "No behavior or upstream result is certified here.\n", file=out)
        print("| Operation | Status | Sections | Rows | Next check |\n|---|---|---|---:|---|", file=out)
        print(*table, sep="\n", file=out)

        print("\n## Checks by source\n\nOffsets refer to the corrected UTF-8 text.\n", file=out)
        for (name, section), items in sorted(by_section.items(), key=lambda x: (x[0][0], min(x[1]))):
            rfc = name.removesuffix(".txt")
            print(f"### [{rfc} {section}]({EDITOR}rfc/{rfc}.html#{section})\n", file=out)
            for offset, action, quote in sorted(items):
                print(f"- Byte {offset} · {action}", file=out)
                if quote:
                    print(f"\n      {quote}\n", file=out)
            print(file=out)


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
    sections = defaultdict(list)
    for section in ann["section"].values():
        source = section["source"]
        name = inputs[source["src"]]
        label = section["short_name"]
        if label.startswith("section-"):
            text, start = texts[name], source["start"]
            number = text[text.rfind(b"\n", 0, start)+1:start].strip().rstrip(b".")
            require(number == label.removeprefix("section-").encode(), f"wrong section number {label}")
        sections[name].append((source["start"], source["end"], label))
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
        source = req["source"]
        location = src["linked"][source["src"]]["file_name"] + ":" + str(source["line"])
        rows.append((name, tuple(ranges), req["level"], location, kinds, ", ".join(sorted(evidence))))

    def fingerprint(items):
        return sha256(json.dumps(sorted(items)).encode()).hexdigest()

    with (run / "links.tsv").open("w") as out:
        for name, bounds, level, _, _, evidence in sorted(rows):
            print(name, bounds[0][0], level, evidence or "UNPAIRED", sep="\t", file=out)
    require(fingerprint(inventory) == INVENTORY, f"review changed inventory {fingerprint(inventory)}")
    require(fingerprint(links) == LINKS, f"review changed links {fingerprint(links)}")
    require(credited == set(ann["cite"]), "uncredited Duvet annotations")
    check_keywords(run, texts, matched)
    worklist(run, sections, texts, rows, missing)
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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--offline", action="store_true", help="refresh only the local worklist from cache")
    mode.add_argument("--refresh", action="store_true", help="redownload standards and errata")
    parser.add_argument("--record", action="store_true", help="build and run the evidence profile")
    parser.add_argument("--only", metavar="FAMILY|STEP-GLOB",
                        help="with --record, run only this evidence family (commit) or the steps matching a glob; "
                             "every other row stays unverified and the recording is marked partial")
    parser.add_argument("--strict", action="store_true", help="fail on any unpaired requirement")
    args = parser.parse_args(argv)
    if args.only and not args.record:
        parser.error("--only selects what --record runs")
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / ".audit.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        update(args)


def update(args):
    doc_links.check(ROOT)
    stale = citations.check(ROOT)
    require(not stale, "audit rows cite what is not in the tree:\n" + "\n".join(stale))
    current = OUT / "worklist.md"
    current.unlink(missing_ok=True)
    if args.record:
        (OUT / "evidence.current").unlink(missing_ok=True)
    tools = OUT / "tools"
    if not (tools / "bin/duvet").is_file():
        require(not args.offline, "incomplete Duvet cache, run mise run verify:requirements")
        subprocess.run(["cargo", "install", "--locked", "--root", tools,
                        "--version", "=0.4.3", "duvet"], check=True)
    installed = tomllib.loads((tools / ".crates.toml").read_text())["v1"]
    package = "duvet 0.4.3 (registry+https://github.com/rust-lang/crates.io-index)"
    require(installed.get(package) == ["duvet"],
            "expected Duvet 0.4.3 under target/duvet/tools")
    directory = (tempfile.TemporaryDirectory(dir=OUT) if args.offline
                 else nullcontext(tempfile.mkdtemp(prefix="run-", dir=OUT)))
    with directory as path:
        run = Path(path)
        if not args.offline:
            print(f"Duvet artifacts in {run}", flush=True)
        (run / "tool.sha256").write_text(sha256((tools / "bin/duvet").read_bytes()).hexdigest() + "\n")
        source = evidence.source_id(ROOT)
        prepare(run, args.refresh, args.offline)
        check_operations(run)
        missing = report(run)
        check_commit_pairs(run / "report.json")
        # Publish only a complete audit. Strict mode can still report open work.
        require(source == evidence.source_id(ROOT), "source changed while auditing")
        try:
            if args.record:
                state = evidence.track(ROOT, OUT, source, run / "report.json", args.only)
        finally:
            require(source == evidence.source_id(ROOT), "source changed during verification")
            attached, info = evidence.summary(ROOT, OUT, run / "report.json")
            print(info.splitlines()[0], flush=True)
            # One line per family: how many rows have independent wire evidence (verify/EVIDENCE.md).
            show = False
            for line in info.splitlines():
                # The family line and the indented MISMATCH / UNVERIFIED / DEVIATION lines under it.
                show = line.startswith("Row evidence") or (show and line.startswith("  "))
                if show:
                    print(line, flush=True)
            title, body = (run / "worklist.md").read_text().split("\n", 1)
            (run / "current.tmp").write_text(f"{title}\n\n{info}\n\n## Source coverage\n{body}")
            (run / "current.tmp").replace(current)
    print(f"Verification worklist in {current}", flush=True)
    if args.record:
        require(attached, "recorded evidence did not pass independent readback")
        if state == "partial":
            raise SystemExit("partial recording saved · " + (
                f"only `{args.only}` was recorded, every other row is unverified, not the full release recording"
                if args.only else "blocked reference comparison remains open"))
    if args.strict and missing:
        raise SystemExit(f"unpaired Duvet requirements: {missing}")
    print(f"Checked source links for {SECTION}. Server conformance remains open.")


if __name__ == "__main__":
    main()
