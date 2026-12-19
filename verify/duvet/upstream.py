"""Read the pinned --extended tables in RUN/{linux,second}/{pynfs.log,status}.

Keep all 114 original outcomes per peer. The driver's zero exit only means
it finished. The Rust suite separately checks provenance and fixture behavior.
"""
from collections import Counter
from pathlib import Path


def _table(peer: Path, cases: dict[str, str]) -> dict[str, str]:
    if (peer / "status").read_bytes() != b"0\n":
        raise ValueError(f"{peer.name}: incomplete pynfs execution")
    log = (peer / "pynfs.log").read_bytes().decode()
    lines = log.split("\n")
    bars = [i for i, line in enumerate(lines) if line == "*" * 50]
    if len(bars) != 2:
        raise ValueError(f"{peer.name}: expected one pynfs table")
    start, end = bars
    results = {}
    status = None
    for line in lines[start + 1:end]:
        # testmod.Test.display wraps non-pass diagnostics at column 11.
        if status and status != "PASS" and line.startswith(" " * 11):
            continue
        row, _, status = line.partition(" : ")
        fields = row.split()
        if len(fields) != 2 or cases.get(fields[0]) != fields[1] or fields[0] in results:
            raise ValueError(f"{peer.name}: unexpected or duplicate pynfs case {line!r}")
        if status not in {"PASS", "FAILURE", "WARNING", "UNSUPPORTED", "OMIT", "WAITING TO RUN"}:
            raise ValueError(f"{peer.name}: unknown pynfs outcome {status!r}")
        results[fields[0]] = status
    if results.keys() != cases.keys():
        raise ValueError(f"{peer.name}: missing pynfs cases {sorted(cases.keys() - results.keys())}")
    counts = Counter(results.values())
    skipped = counts["OMIT"] + counts["WAITING TO RUN"]
    warned = counts["WARNING"] + counts["UNSUPPORTED"]
    if lines[end + 1:] != [
        f"Command line asked for {len(cases)} of 266 tests",
        f"Of those: {skipped} Skipped, {counts['FAILURE']} Failed, {warned} Warned, "
        f"{counts['PASS']} Passed",
        "",
    ]:
        raise ValueError(f"{peer.name}: incomplete or inconsistent pynfs totals")
    return results


def outcomes(run: Path, expected: list[str]) -> dict[str, dict[str, str]]:
    """Match suite extended-cases against the reviewed code and function pairs."""
    inventory = Path(__file__).resolve().parents[1] / "pynfs.tsv"
    cases = {}
    for line in inventory.read_text().splitlines()[1:]:
        code, function, group, _, _ = line.split("\t")
        if group in {"smoke", "normal", "seeded", "extended"}:
            cases[code] = function
    if len(expected) != 114 or len(cases) != 114 or set(expected) != cases.keys():
        raise ValueError("unexpected --extended roster")
    return {peer: _table(run / peer, cases) for peer in ("linux", "second")}
