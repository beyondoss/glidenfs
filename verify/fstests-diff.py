#!/usr/bin/env python3
"""Compare two verify/fstests.sh xfstests verdict files (test<TAB>pass|fail|notrun).

usage: fstests-diff.py REFERENCE.tsv CANDIDATE.tsv

Prints per-file counts and the tests whose verdict differs. A test that passes on the reference
(Linux nfsd) and fails on the candidate (GlideNFS) is a finding; the rest are listed for the record.
"""
import sys
from collections import Counter


def load(path):
    with open(path) as f:
        return dict(line.rstrip("\n").split("\t") for line in f if line.strip())


def main():
    ref, cand = (load(p) for p in sys.argv[1:3])
    for name, d in (("reference", ref), ("candidate", cand)):
        print(name, dict(Counter(d.values())))
    both_fail = sorted(t for t in ref if ref[t] == "fail" and cand.get(t) == "fail")
    findings = sorted(t for t in ref if ref[t] == "pass" and cand.get(t) == "fail")
    other = sorted(t for t in set(ref) | set(cand) if ref.get(t) != cand.get(t) and t not in findings)
    print("FINDINGS (pass on reference, fail on candidate):", *findings, sep="\n  ")
    print("fail on both:", *both_fail, sep="\n  ")
    print("other differences:", *(f"{t} ref={ref.get(t)} cand={cand.get(t)}" for t in other), sep="\n  ")
    return 1 if findings else 0


sys.exit(main())
