"""`run.sh status DIR`: the state folder's status.json as a few short lines.

Exit 0: running or finished with nothing wrong. 1: failed. 2: no news for three
minutes, so the soak is not running.
"""
import json
import os
import sys
import time


def main(folder):
    try:
        with open(os.path.join(folder, "status.json")) as file:
            said = json.load(file)
    except (OSError, ValueError) as error:
        print(f"NO STATUS: {error}")
        return 2
    age = int(time.time() - said["written_at"])
    verdict = said["verdict"]
    failed = verdict == "FAILED"
    ended = failed or verdict == "PASSED" or verdict.startswith("STOPPED")
    dead = not ended and age > 180
    lines = []
    if dead:
        lines.append(f"DEAD? no news for {age // 60} min. Below is old.")
    lines.append(f"{verdict} ({age} s ago)")
    failure = said.get("failure")
    if failure:
        # One line: of a run that missed a kind, the list of what it missed.
        what = failure["what"].strip()
        missed = what[what.find("NEVER HAPPENED") :] if "NEVER HAPPENED" in what else what
        lines.append("broke: " + " ".join(missed.split())[:300])
        lines.append(f"evidence: {failure.get('evidence', folder)}")
    if "hours_done" in said:
        left = said["hours_left"]
        left = "no end set" if left is None else f"{left:.1f} h left"
        lines.append(f"{said['hours_done']:.1f} h done, {left}, part {said['parts']}")
        lines.append(f"seed {said['seed']}, {said['load']}, lending {said['lending']}")
        lines.append(f"{said['operations']:,} operations, {said['checkpoints']} checkpoints")
        by_program = {}
        for name, n in said["operations_by_kind"].items():
            program = name.split()[0]
            by_program[program] = by_program.get(program, 0) + n
        lines.append(" ".join(f"{p}={n:,}" for p, n in by_program.items()))
        stale = said["operations_by_kind"].get("files estale_retried", 0)
        if stale:
            lines.append(f"ESTALE retried (known, Linux): {stale}")
        old = said["operations_by_kind"].get("shared stale_append_reads", 0)
        if old:
            lines.append(f"TOLERATED stale reads (known fault): {old}")
        lines.append("faults: " + " ".join(f"{k}={n}" for k, n in said["faults"].items()))
        missing = said["not_seen_yet"]
        more = f" +{len(missing) - 4}" if len(missing) > 4 else ""
        lines.append("not yet: " + (", ".join(missing[:4]) + more if missing else "nothing"))
        if said["last_fault"]:
            took = said["last_fault_recovery_s"]
            took = "under way" if took is None else f"recovered in {took:.1f} s"
            ago = (said["written_at"] - said["last_fault_at"]) // 60
            lines.append(f"last fault: {said['last_fault']} {ago} min ago, {took}")
        lines.append("now (after warm-up): MB, fds, threads")

        def pair(of, name):
            now, warm = of[name], of[name + "_warm"]
            return f"{'gone' if now is None else now}({'-' if warm is None else warm})"

        for of in said["processes"]:
            values = " ".join(pair(of, n) for n in ("rss_mb", "fds", "threads"))
            lines.append(f" {of['of']}: {values}")
        lines.append(f"cpu {said['cpu_cores_average']:.2f} cores average")
        lines.append(
            f"disk {said['disk_used_mb']} MB, written {said['written_mb']} MB"
            f" ({said['written_mb_an_hour']}/h)"
        )
    print("\n".join(lines[:20]))
    return 2 if dead else 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
