"""Collect local results for one private build. Never infer a verdict from an old log."""
from collections import Counter
from hashlib import file_digest, sha256
from pathlib import Path
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from xml.etree import ElementTree

from upstream import outcomes

FEATURES = ["--locked", "--workspace", "--features", "glidenfs/krb5i,glidenfs-verify/krb5i"]
REPLAY = "glidenfs-kernels::session_replay_model replay_holds"
SHARE = "glidenfs-kernels::share all_base_masks_and_two_prior_reservations"
RECOVERY = "glidenfs volume::grace::tests::stateright::two_restarts"
LIVE = "glidenfs-verify::bin/glidenfs-verify fixture::paired::live_ext4_"
VERUS = "0.2026.11.02.8bf68ee"


def require(condition, why):
    if not condition:
        raise ValueError(why)


def digest(path):
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def inputs(root):
    for name in ("crates", "verify", ".cargo", "Cargo.toml", "Cargo.lock",
                 "rust-toolchain.toml", "mise.toml"):
        base = root / name
        if not base.exists():
            continue
        for path in sorted(base.rglob("*")) if base.is_dir() else [base]:
            require(not path.is_symlink(), f"unexpected source symlink {path}")
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".md":
                yield path


def source_id(root):
    files = [(str(p.relative_to(root)), bool(p.stat().st_mode & 0o100), digest(p)) for p in inputs(root)]
    return sha256(json.dumps(files).encode()).hexdigest()


def publish(out, run, data):
    data["files"] = {str(p.relative_to(run)): digest(p) for p in sorted(run.rglob("*"))
                     if p.is_file() and not p.is_symlink()}
    record = run / "results.json"
    record.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    pointer = run / "pointer.tmp"
    pointer.write_text(f"{run.name} {digest(record)}\n")
    pointer.replace(out / "evidence.current")


def current(root, out, candidate=None):
    name, expected = (out / "evidence.current").read_text().split()
    require(re.fullmatch(r"evidence-[\w-]+", name), "invalid evidence directory")
    run = out / name
    record = run / "results.json"
    require(digest(record) == expected, "changed evidence record")
    data = json.loads(record.read_bytes())
    require(data["source"] == source_id(root), "source changed since verification")
    for key, value in data["files"].items():
        file = run / key
        require(file.is_file() and not file.is_symlink() and digest(file) == value,
                f"missing or changed {key}")
    if candidate:
        require(digest(Path(candidate)) == data["files"].get("server"), "different candidate")
    return {**data, "run": name}


def proofs(raw):
    # cargo-verus emits consecutive JSON objects, including vstd.
    found = []
    while raw.strip():
        raw = raw.lstrip()
        doc, end = json.JSONDecoder().raw_decode(raw)
        raw = raw[end:]
        result = doc["verification-results"]
        require(result["success"] and result["is-verifying-entire-crate"]
                and not result["encountered-error"] and not result["encountered-vir-error"]
                and result["verified"] > 0 and result["errors"] == 0, "incomplete Verus verification")
        if any(key.startswith("glidenfs_kernels::") for key in doc["func-details"]):
            found.append(doc)
    require(len(found) == 1, "expected exactly one kernel proof report")
    doc, = found
    require(doc["verus"]["version"] == VERUS, "unreviewed Verus version")
    functions = []
    for module in doc["times-ms"]["smt"]["smt-run-module-times"]:
        for item in module["function-breakdown"]:
            name = item["function"]
            require(name.startswith("glidenfs_kernels::") and item["success"] is True,
                    f"unverified function {name}")
            functions.append(name.removeprefix("glidenfs_kernels::"))
    required = {"shares::Scan::new", "shares::Scan::add", "shares::Scan::granted",
                "shares::distribute", "shares::associate", "grace::admit", "grace::completion"}
    required.update("session_replay::" + name for name in (
        "needs_identity", "next", "decide", "started", "replayable", "finished",
        "executes_once", "wraps", "first_use"))
    require(required <= set(functions) and doc["verification-results"]["verified"] >= len(required),
            "missing kernel function proofs")
    return {"tool": doc["verus"], "summary": doc["verification-results"],
            "functions": sorted(functions)}


def junit(path, expected, observed=None):
    root = ElementTree.parse(path).getroot()
    rows = {}
    for suite in root.findall("testsuite"):
        for case in suite.findall("testcase"):
            key = case.get("classname") + " " + case.get("name")
            require(key not in rows and case.get("classname") == suite.get("name"),
                    f"unexpected or duplicate case {key}")
            tags = {child.tag for child in case} - {"system-out", "system-err"}
            rows[key] = "PASS" if not tags else " ".join(sorted(tags)).upper()
    if observed is not None:
        observed.update(rows)
    require(rows.keys() == expected and len(rows) == int(root.get("tests")) > 0
            and root.get("skipped", "0") == root.get("failures") == root.get("errors") == "0"
            and set(rows.values()) == {"PASS"},
            "JUnit results do not match the selected tests")
    return rows


def share_capture(directory, peer):
    lines = (directory / "manifest").read_text().splitlines()
    require(lines[1].startswith("OBSERVED ") and lines[1] == lines[-1], "missing backing witnesses")
    if peer == "linux":
        lines = [line for line in lines if not line.startswith("REFERENCE FAILURE: Linux OPEN ")]
    require(len(lines) == 2 * 576 + 3, "incomplete OPEN matrix")
    seen = set()
    for request, response in zip(lines[2:-1:2], lines[3:-1:2], strict=True):
        row = re.fullmatch(r"(Linux|GlideNfs) requester=(OtherClient|OtherOwner|SameOwner) "
                           r"held=\(([1-3]), ([0-3])\) request=\(([0-3]), ([0-3])\) "
                           r"rfc=(0|22|10015) a_start=\d+ b_start=\d+", request)
        got = re.fullmatch(r"status=(\d+) a_end=\d+ b_end=\d+", response)
        require(row and got and (row[1] == "Linux") == (peer == "linux"), "wrong share trial")
        require(peer == "linux" or row[7] == got[1], "wrong candidate share status")
        seen.add(row.groups()[1:6])
    require(len(seen) == 576, "duplicate share trial")
    for side in ("holder", "requester"):
        require((directory / (side + ".wire")).stat().st_size > 0, f"missing {side} capture")


def paired(run, src, text, name, candidate):
    paths = re.findall(r"^Private artifacts: (.+)$", text, re.M)
    require(len(paths) == 1, f"missing paired artifacts for {name}")
    base = Path(paths[0])
    require(base.parent == src / "target/verification" and digest(base / "server") == candidate,
            f"wrong server for {name}")
    dest = run / name
    headers = []
    for peer in ("linux", "candidate"):
        directory = base / peer
        header = (directory / "manifest").read_text().splitlines()[0]
        require(re.fullmatch(r"owner=\d+ candidate_sha256=" + candidate, header),
                f"wrong {peer} manifest")
        if name == "live_ext4_shares-capture":
            share_capture(directory, peer)
        headers.append(header)
        wires = list(directory.glob("*.wire"))
        require(wires and all(p.stat().st_size for p in wires), f"missing {peer} wire data")
        shutil.copytree(directory, dest / peer, ignore=shutil.ignore_patterns("model"))
    require(headers[0] == headers[1], "different Linux and candidate trial identities")


def collect(root, out, run, src, data):
    for path in inputs(root):
        copy = src / path.relative_to(root)
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(path, copy)
    require(source_id(src) == data["source"], "source changed during copy")
    env = {k: v for k, v in os.environ.items() if not k.startswith(
        ("RUST", "VERUS", "CARGO_", "GLIDENFS_", "NEXTEST", "CANDIDATE", "SUITE_"))}
    for key in ("CARGO_HOME", "CARGO_NET_OFFLINE", "CARGO_BUILD_JOBS", "RUSTUP_HOME"):
        if key in os.environ:
            env[key] = os.environ[key]
    env.update(RUSTUP_TOOLCHAIN="1.92.0", CARGO_TARGET_DIR=str(src / "target"),
               CARGO_TERM_COLOR="never", RUSTFLAGS="-Dwarnings", RUSTDOCFLAGS="-Dwarnings",
               PYTHONNOUSERSITE="1")
    # Let the pinned registry step compile its modules before the captured trials.
    env.pop("PYTHONDONTWRITEBYTECODE", None)
    env["PATH"] = str(root / "target/pynfs-env/bin") + os.pathsep + env["PATH"]
    target = src / "target"
    commands = data["commands"] = []

    def execute(log, *args, **overrides):
        print(f"Collecting {log}", flush=True)
        step = {"log": log, "argv": list(map(str, args))}
        commands.append(step)
        with (run / log).open("xb") as stdout, (run / (log + ".stderr")).open("xb") as stderr:
            result = subprocess.run(args, cwd=src, env={**env, **overrides},
                                    stdout=stdout, stderr=stderr)
        step["exit"] = result.returncode
        if result.returncode:
            raise ValueError(f"{log} failed ({result.returncode}), see {run / log} and its stderr")
        return (run / log).read_text()

    execute("rustc.log", "rustc", "-vV")
    execute("cargo.log", "cargo", "-Vv")
    execute("nextest.log", "cargo", "nextest", "--version")
    table = execute("share.in", sys.executable, "verify/share_table.py", out / "inputs")
    require(table == (src / "verify/fixtures/share-status.in").read_text(), "stale share table")
    execute("build.log", "cargo", "build", *FEATURES, "--release")
    server, verifier = run / "server", run / "verifier"
    shutil.copy(target / "release/glidenfs", server)
    shutil.copy(target / "release/glidenfs-verify", verifier)
    shutil.copy(target / "release/mount-probe", run / "mount-probe")
    candidate = digest(server)
    if os.environ.get("CANDIDATE"):
        require(candidate == digest(Path(os.environ["CANDIDATE"])), "different candidate")
    print(f"Release server SHA-256 {candidate}", flush=True)
    listing = json.loads(execute("list.json", "cargo", "nextest", "list", *FEATURES,
                                 "--message-format", "json"))
    tests = {}
    binaries = {}
    for suite, spec in listing["rust-suites"].items():
        require(spec["status"] == "listed", f"cannot list {suite}")
        path = Path(spec["binary-path"])
        binaries[suite] = path
        shutil.copy(path, run / path.name)
        for test, info in spec["testcases"].items():
            tests[f"{suite} {test}"] = "IGNORED" if info["ignored"] else "PENDING"
    expected = {key for key, status in tests.items() if status == "PENDING"}
    live = {key for key in tests if key.startswith(LIVE)}
    require({REPLAY, SHARE} <= expected and RECOVERY in tests and LIVE + "shares" in live
            and len(live) == 7 and listing["test-count"] == len(tests), "unexpected test roster")
    data["tests"] = tests
    data["harnesses"] = {suite: path.name for suite, path in binaries.items()}
    try:
        execute("rust.log", "cargo", "nextest", "run", *FEATURES, "--user-config-file", "none",
                "--config-file", "verify/duvet/nextest.toml", "-P", "evidence", "-j", "4")
    finally:
        xml = target / "nextest/evidence/results.xml"
        if xml.exists():
            shutil.copy(xml, run / "tests.xml")
            junit(run / "tests.xml", expected, tests)
    require(xml.exists(), "missing JUnit report")
    docs = execute("doctests.log", "cargo", "test", *FEATURES, "--doc")
    doc_tests = re.findall(r"^test (.+) \.\.\. ok$", docs, re.M)
    require(doc_tests and " ... ignored" not in docs, "missing or ignored doctests")
    tests.update({"doctest " + name: "PASS" for name in doc_tests})

    raw = execute("proof.json", "cargo", "verus", "verify", "--locked", "-p", "glidenfs-kernels",
                  "--", "--output-json", "--time-expanded", RUSTUP_TOOLCHAIN="1.99.1",
                  CARGO_TARGET_DIR=str(src / "verus-target"), RUSTFLAGS="")
    data["verus"] = proofs(raw)
    data["linux"] = {"release": os.uname().release,
                     "image": digest(Path("/boot/vmlinuz-" + os.uname().release))}
    references = data["references"] = {}
    for key in [RECOVERY, *sorted(live)]:
        tests[key] = "INCOMPLETE"
        suite, test = key.split(" ", 1)
        name = test.split("::")[-1]
        text = execute(name, binaries[suite], test, "--exact", "--ignored", "--nocapture",
                       "--test-threads=1", CANDIDATE=str(server))
        require("test result: ok. 1 passed; 0 failed; 0 ignored;" in text, f"did not run {test}")
        if key in live:
            stderr = (run / (name + ".stderr")).read_text()
            paired(run, src, stderr, name + "-capture", candidate)
            references[name] = [line for line in (text + stderr).splitlines()
                                if "REFERENCE FAILURE" in line]
        tests[key] = "PASS"

    execute("replay.log", verifier, "suite", "replay")
    profiles = data["profiles"] = {}
    for profile in ("rpc", "conformance", "check", "isolate", "mounted"):
        text = execute(profile + ".log", verifier, profile, server)
        path, = re.findall(r"^Private artifacts: (.+)$", text, re.M)
        base = Path(path)
        require(base.parent == target / "verification", f"wrong fixture directory for {profile}")
        manifests = {"isolate": ["manifest"],
                     "mounted": ["candidate-revalidate/manifest", "candidate-normal/manifest"]}
        for manifest in manifests.get(profile, ["candidate/manifest"]):
            require((base / manifest).read_text().splitlines()[0] == "candidate_sha256=" + candidate,
                    f"wrong server for {profile}")
        verdict = (base / "verdict").read_text().strip()
        require(verdict and verdict in text and not verdict.startswith(("FAIL", "CONTROL")),
                f"missing verdict for {profile}")
        profiles[profile] = verdict
        references[profile] = [line for line in text.splitlines()
                               if "REFERENCE FAILURE" in line or "differs:" in line]
        shutil.copytree(base, run / profile, ignore=shutil.ignore_patterns("volume", "model", "left", "right"))

    roster = execute("roster", verifier, "suite", "extended-cases").split()
    repo = Path(os.environ.get("PYNFS", root / "target/pynfs-src")).resolve()
    try:
        execute("upstream.log", "bash", "verify/pynfs.sh", "--extended", repo, server)
    finally:
        for capture in target.glob("pynfs.*/second"):
            for peer in ("linux", "second"):
                shutil.copytree(capture.parent / peer, run / peer, ignore=shutil.ignore_patterns("vol"))
            require((run / "second/fixture.sha256").read_text().strip() == candidate, "wrong pynfs server")
            data["upstream"] = outcomes(run, roster)
    shutil.copy(target / "debug/glidenfs-verify", run / "suite-verifier")
    execute("compare.log", verifier, "suite", "compare-extended", run / "linux", run / "second")
    require("upstream" in data, "missing upstream captures")
    for path in binaries.values():
        require(digest(path) == digest(run / path.name), f"changed test executable {path.name}")
    require(digest(run / "mount-probe") == digest(target / "release/mount-probe"), "changed mount probe")
    require(candidate == digest(server) and digest(verifier) == digest(target / "release/glidenfs-verify"),
            "changed release executable")
    require(data["source"] == source_id(src) == source_id(root), "changed verification source")


def share_links(report, data):
    # The audited citations pin these offsets in the corrected text. Selection
    # of the input set belongs to the caller, outside the scan contract.
    decisions = {461890: ["new"], 461986: ["add"], 462152: ["add", "granted"], 462248: []}
    links = (report.parent / "links.tsv").read_text().splitlines()
    paired = {int(fields[1]) for row in links if (fields := row.split("\t"))[0] == "rfc8881.txt"
              and "CITATION " in fields[3] and "TEST " in fields[3]}
    require(decisions.keys() <= paired, "share links changed")
    results = {}
    for offset, methods in decisions.items():
        names = ["shares::Scan::" + method for method in methods]
        require(set(names) <= set(data["verus"]["functions"]), "missing share proof")
        results[str(offset)] = {"functions": names, "tests": [SHARE, LIVE + "shares"] if names
                                else [LIVE + "shares"]}
    return results


def preserve_failure(src, run):
    # A fixture can abort before the normal capture validation and copy.
    base = src / "target/verification"
    for path in base.rglob("*"):
        if path.name in {"manifest", "verdict", "stdout", "stderr"} or path.suffix == ".wire":
            if path.is_file() and not path.is_symlink():
                saved = run / "incomplete" / path.relative_to(base)
                saved.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, saved)


def track(root, out, source, report):
    run = Path(tempfile.mkdtemp(prefix="evidence-", dir=out))
    print(f"Private build evidence in {run}", flush=True)
    data = {"state": "failed", "source": source, "duvet": digest(report),
            "lock": digest(root / "Cargo.lock")}
    try:
        with tempfile.TemporaryDirectory(prefix="glidenfs-build-") as scratch:
            src = Path(scratch).resolve()
            try:
                collect(root, out, run, src, data)
            except (Exception, KeyboardInterrupt):
                preserve_failure(src, run)
                raise
        data["shares"] = share_links(report, data)
        data["state"] = "collected"
    except (Exception, KeyboardInterrupt) as error:
        data["error"] = str(error) or type(error).__name__
        raise
    finally:
        publish(out, run, data)


def summary(root, out, report):
    if not (out / "evidence.current").exists():
        return "No build evidence attached. Run `mise run verify:evidence`."
    try:
        data = current(root, out, os.environ.get("CANDIDATE"))
        require(data["duvet"] == digest(report), "Duvet source mapping changed")
    except (OSError, ValueError, KeyError) as error:
        return f"**Build evidence unavailable** — {error}"
    run = data["run"]
    details = f"[Per-test results and artifact hashes]({run}/results.json)"
    if data["state"] != "collected":
        return f"**Incomplete run** — {data.get('error', 'no verdict')}. {details}"
    files, tests, proof = data["files"], data["tests"], data["verus"]
    lines = [
        "## Exact build evidence", "",
        f"Server `{files['server']}` · verifier `{files['verifier']}`",
        f"Source `{data['source']}` · {details}", "",
        f"Rust and live tests · {dict(Counter(tests.values()))}. "
        f"[Nextest JUnit]({run}/tests.xml) covers the ordinary Rust tests.",
        "Release checks · " + ", ".join(f"[{key}]({run}/{key}.log)" for key in data["profiles"]) + ".",
        f"Stateright · replay {tests[REPLAY]}, two restarts {tests[RECOVERY]}.",
        f"Verus {VERUS} · {proof['summary']['verified']} verified, zero errors in "
        f"glidenfs-kernels. [Source proofs]({run}/proof.json) cover the listed functions.",
        "",
        f"§9.7 · regenerated table, finite test {tests[SHARE]}, "
        f"[paired wire test]({run}/live_ext4_shares) {tests[LIVE + 'shares']}. "
        "Tests are linked to the source rows below. A proof covers only the named contract.", "",
        "| RFC 8881 §9.7 byte | Tests passed | Verus coverage |",
        "|---|---|---|",
        *[f"| {offset} | {', '.join('matrix' if t == SHARE else 'wire' for t in row['tests'])} "
          f"| {', '.join(row['functions']) or 'Caller selection remains unproved'} |"
          for offset, row in data["shares"].items()], "",
        "### Upstream outcomes", "",
        "Only the extended profile ran. The other 152 cases have no result from this run.", "",
        "| Peer | Original outcomes |", "|---|---|"]
    for peer, results in data["upstream"].items():
        label = "GlideNFS" if peer == "second" else "Linux"
        lines.append(f"| [{label}]({run}/{peer}/pynfs.log) | {dict(Counter(results.values()))} |")
    lines.extend(["", "### Reference discrepancies", ""])
    for test, messages in data["references"].items():
        log = test + (".log" if test in data["profiles"] else ".stderr")
        lines.extend(f"- [{test}]({run}/{log}) · {message}" for message in messages)
    return "\n".join(lines)
