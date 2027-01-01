#!/usr/bin/env python3
"""Judge one planted bug of the client. See client.sh.

judge.py collect COVER_DIR OUT          lcov files SEED.lcov to which seeds ran which line
judge.py class PATCH COVER CLEAN_A CLEAN_B SEEDS
    prints: class, a seed to trace (or -), seeds found, seeds that differ, changed lines that ran / all, and the rules broken
"""
import collections, difflib, json, pathlib, re, subprocess, sys, tempfile


def collect(where, out):
    lines = collections.defaultdict(dict)
    for f in pathlib.Path(where).glob("*.lcov"):
        seed, name = int(f.stem), None
        for l in f.read_text().splitlines():
            if l.startswith("SF:"):
                name = l[3 + l[3:].index("crates/"):] if "crates/" in l else l[3:]
            elif l.startswith("DA:"):
                n, count = l[3:].split(",")[:2]
                ran = lines[name].setdefault(n, [])
                if int(count) and seed not in ran:
                    ran.append(seed)
    json.dump(lines, open(out, "w"))


def code(text):
    t = text.strip()
    return bool(t) and not t.startswith("//") and not re.fullmatch(r"[\}\)\]\{;,?]*|\} else \{", t)


def changed(patch):
    """The lines of the unpatched source that the patch is about: those it takes away, and for what it only adds, the line it adds before.
    From the source as patched, not from the numbers in the patch, which `patch` allows to be off."""
    out = []
    names = [l[4:].split("\t")[0].removeprefix("b/") for l in pathlib.Path(patch).read_text().splitlines() if l.startswith("+++ ")]
    with tempfile.TemporaryDirectory() as at:
        for name in names:
            to = pathlib.Path(at, name)
            to.parent.mkdir(parents=True, exist_ok=True)
            to.write_bytes(pathlib.Path(name).read_bytes())
        with open(patch) as said:
            subprocess.run(["patch", "-p1", "-s", "--no-backup-if-mismatch", "-d", at], stdin=said, stdout=subprocess.DEVNULL, check=True)
        for name in names:
            was = pathlib.Path(name).read_text().splitlines()
            now = pathlib.Path(at, name).read_text().splitlines()
            lines = set()
            for op, i, j, k, m in difflib.SequenceMatcher(None, was, now, autojunk=False).get_opcodes():
                if op == "equal":
                    continue
                gone = {n + 1 for n in range(i, j) if code(was[n])}
                if not gone and any(code(l) for l in now[k:m]):
                    # Only added: the next line that says something, a closing brace too.
                    n = i
                    while n < len(was) - 1 and (not was[n].strip() or was[n].strip().startswith("//")):
                        n += 1
                    gone = {n + 1}
                lines |= gone
            out.extend((name, n) for n in sorted(lines))
    return out


def seeds(path):
    return {int(f[0]): f[1:] for f in (l.split("\t") for l in pathlib.Path(path).read_text().splitlines())}


def judge(patch, cover, clean_a, clean_b, bug):
    cover = json.load(open(cover))
    a, b, c = seeds(clean_a), seeds(clean_b), seeds(bug)
    # A seed that differs from itself says nothing. [observed, disk, fingerprint, rule]
    stable = [s for s in a if (a[s][0], a[s][1], a[s][3]) == (b[s][0], b[s][1], b[s][3])]
    found = sorted(s for s in stable if a[s][3] == "-" and c[s][3] != "-")
    differ = sorted(s for s in stable if (a[s][0], a[s][1], a[s][3]) != (c[s][0], c[s][1], c[s][3]))
    schedule = sum(a[s][2] != c[s][2] for s in stable if s not in differ)
    lines = changed(patch)
    known = [(f, n) for f, n in lines if str(n) in cover.get(f, {})]
    ran = [(f, n) for f, n in known if cover[f][str(n)]]
    reached = sorted({s for f, n in ran for s in cover[f][str(n)]} & set(stable))
    if found:
        kind, trace = "found", found[0]
    elif not known:
        kind, trace = "unknown", differ[0] if differ else "-"
    elif not ran:
        kind, trace = "never-ran", "-"
    elif differ:
        kind, trace = "changed", differ[0]
    else:
        kind, trace = "same", reached[0] if reached else "-"
    rules = collections.Counter(c[s][3] for s in found)
    print("\t".join(map(str, [
        kind,
        trace,
        f"found {len(found)}: {found[:8]} {dict(rules.most_common(3))}" if found else "found 0",
        f"differ {len(differ)}: {differ[:8]}",
        f"ran in {len(reached)} stories",
        "lines " + " ".join(f"{f.removeprefix('crates/')}:{n}={len(cover[f][str(n)]) if str(n) in cover.get(f, {}) else '?'}" for f, n in lines),
        f"same answers but another schedule {schedule}",
    ])))


def noise(clean_a, clean_b):
    a, b = seeds(clean_a), seeds(clean_b)
    unstable = sorted(s for s in a if (a[s][0], a[s][1], a[s][3]) != (b[s][0], b[s][1], b[s][3]))
    broken = sorted(s for s in a if s not in unstable and a[s][3] != "-")
    print(f"clean: {len(a)} stories, {len(unstable)} differ from themselves and are left out {unstable[:20]}; {len(broken)} break a rule without a bug "
          f"{dict(collections.Counter(a[s][3] for s in broken))}; {sum(a[s][2] != b[s][2] for s in a)} have another fingerprint the second time")


{"collect": collect, "class": judge, "noise": noise}[sys.argv[1]](*sys.argv[2:])
