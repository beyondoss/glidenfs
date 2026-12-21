"""Table-driven independent evidence: audit rows against recorded Linux and GlideNFS wire captures.

A row (verify/evidence/<family>.toml) names its audit id, its RFC 8881 span as Duvet byte offsets, one or
more checks and the paired capture case that exercises it. A case is a `live_ext4_*` test that ran the
same COMPOUND sequence against Linux nfsd and GlideNFS and wrote, per peer, a capture plus evidence.json
(crates/verify/src/wire/evidence.rs). This module decodes those bytes with wirecap.py alone and decides
each row. See verify/EVIDENCE.md for how a family adds rows.

A row is VERIFIED when, on a capture whose build and framing check out:
  - GlideNFS gives the outcome the RFC requires (the row's `expect` and `assert`);
  - Linux gives the same outcome, or the row declares `[row.deviation.linux]` (a reason and the outcome
    Linux gives) and Linux gives exactly that: "reference deviates; RFC decides";
  - every listed pynfs code has the same result on both peers.
Anything else leaves it unverified, and a wrong outcome is a MISMATCH, never silently dropped.
"""
import ast
import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wirecap  # noqa: E402

TABLES = Path(__file__).resolve().parents[1] / "evidence"
AUDIT = Path(__file__).resolve().parents[1] / "audit"
PEERS = {"linux": "linux", "glidenfs": "candidate"}  # peer role -> capture directory name
MANIFEST = "evidence.json"
STATES = ("verified", "deviation", "mismatch", "unverified", "rejected", "missing")
# A declared GlideNFS deviation (`[row.deviation.glidenfs]`) names these: the reason, the ledger decision that
# accepted it, the RFC sentence it departs from (it must open one of the row's Duvet spans) and the outcome
# GlideNFS actually gives (`expect`, `assert`). Such a row is never verified.
GLIDENFS_DEVIATION_FIELDS = ("why", "ledger", "rfc", "expect")


class Reject(ValueError):
    """The recorded bytes cannot be trusted (framing, build, manifest)."""


class Table:
    def __init__(self, path):
        raw = tomllib.loads(Path(path).read_text())
        self.family = raw["family"]
        self.audit = raw.get("audit")
        self.cases = {c["name"]: c for c in raw.get("case", [])}
        self.rows = {}
        for row in raw.get("row", []):
            row = normalise(row)
            if row["id"] in self.rows:
                raise ValueError(f"{self.family}: duplicate row {row['id']}")
            if row.get("case") and row["case"] not in self.cases:
                raise ValueError(f"{self.family} {row['id']}: unknown case {row['case']}")
            self.rows[row["id"]] = row
        self.total_ids = audit_ids(self.audit) | set(self.rows)

    def live_steps(self):
        """Recorder steps whose output this table reads."""
        return tuple(sorted(c["test"] for c in self.cases.values()))

    def needs_pynfs(self):
        return any(r["pynfs"] for r in self.rows.values())


def normalise(row):
    """Shorthand for one check lives on the row itself."""
    row = dict(row)
    if "check" not in row:
        row["check"] = [{k: row.pop(k) for k in ("step", "expect", "expect_any", "assert", "deviation", "rpc") if k in row}]
    for check in row["check"]:
        if row.get("case") and "step" not in check:
            raise ValueError(f"{row['id']}: a check needs a step")
        check.setdefault("rpc", False)  # true: the check itself decides an RPC rejection (reply_stat, accept_stat)
        check.setdefault("expect", [])
        check.setdefault("assert", [])
    row.setdefault("offsets", [])
    row.setdefault("pynfs", [])
    row.setdefault("peers", ["linux", "glidenfs"])
    return row


def audit_ids(path):
    if not path:
        return set()
    return set(re.findall(r"(?m)^\| ([A-Z]+(?:-[A-Z]+)?-?[0-9]+[a-z]?) \|", (Path(path) if Path(path).is_absolute()
                                                          else TABLES.parents[1] / path).read_text()))


def realm_cases(directory=TABLES):
    """Cases that run in the private Kerberos realm of verify/kerberos.sh (`realm = true` in the table)."""
    return {c["test"].removeprefix("live_ext4_") for t in tables(directory).values() for c in t.cases.values() if c.get("realm")}


def tables(directory=TABLES):
    return {t.family: t for t in (Table(p) for p in sorted(Path(directory).glob("*.toml")))}


# ---- recorded evidence ---------------------------------------------------------------------------

class Case:
    """One peer's recorded output for one case: its manifest and capture bytes (either may be absent)."""

    def __init__(self, manifest=None, captures=None):
        self.manifest, self.captures = manifest, captures or {}

    def copy(self):
        return Case(json.loads(json.dumps(self.manifest)) if self.manifest is not None else None,
                    dict(self.captures))


def load(root, table):
    """Read every case from <root>/<test>-capture/<peer dir>/ (evidence.paired copies it there)."""
    out = {}
    for name, case in table.cases.items():
        for role, directory in PEERS.items():
            base = Path(root) / (case["test"] + "-capture") / directory
            manifest = None
            if (base / MANIFEST).is_file():
                try:
                    manifest = json.loads((base / MANIFEST).read_text())
                except ValueError as error:
                    manifest = {"unreadable": str(error)}
            captures = {p.name: p.read_bytes() for p in base.glob("*.wire")} if base.is_dir() else {}
            out[name, role] = Case(manifest, captures)
    return out


def live_cases(directory=TABLES):
    """Names of the paired tests (without `live_ext4_`) that the tables need recorded."""
    return {c["test"].removeprefix("live_ext4_") for t in tables(directory).values() for c in t.cases.values()}


def pynfs_outcomes(upstream):
    """upstream.outcomes() names its peers linux/second; the tables say linux/glidenfs."""
    return {"linux": upstream["linux"], "glidenfs": upstream["second"]}


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


_DECODED = {}


def _exchanges(blob, closed):
    """`wirecap.exchanges`, remembered by the capture's bytes: a control changes one capture at a time, so
    the others of the family are decoded once, not once per control. Decoding is a pure function of the
    bytes and the closed claims, and nothing here mutates an exchange."""
    key = (hashlib.sha256(blob).digest(), frozenset(closed))
    if key not in _DECODED:
        _DECODED[key] = wirecap.exchanges(blob, closed)
    return _DECODED[key]


class Decoded:
    """A peer's case after integrity checks: row steps located in decoded exchanges."""

    def __init__(self, case, role, data, build):
        self.steps = {}
        self.exchange_of = {}
        self.all = []
        m = data.manifest
        if m is None:
            raise Reject(f"{role} {case}: no evidence.json")
        if "unreadable" in m:
            raise Reject(f"{role} {case}: unreadable evidence.json")
        if m.get("case") != case or m.get("peer") != role:
            raise Reject(f"{role} {case}: manifest names case {m.get('case')} peer {m.get('peer')}")
        if m.get("build_sha256") != build:
            raise Reject(f"{role} {case}: wrong build {m.get('build_sha256')}")
        decoded = {}
        for name in m.get("captures", []):
            if name not in data.captures:
                raise Reject(f"{role} {case}: capture {name} was dropped")
            closed = set()
            for e in m.get("rows", []):
                if e.get("closed") is not None and e.get("closed") is not True or (e.get("closed") and e.get("back")):
                    raise Reject(f"{role} {case}: row {e.get('id')} has a malformed closed claim")
                if e.get("capture") == name and e.get("closed"):
                    closed.add(e.get("xid"))
            try:
                decoded[name] = _exchanges(data.captures[name], closed)
            except wirecap.WireError as error:
                raise Reject(f"{role} {case}: capture {name} {error}") from error
            if not decoded[name]:
                raise Reject(f"{role} {case}: capture {name} is empty")
            self.all += [e for e in decoded[name] if not e.back]
        if set(data.captures) - set(decoded):
            raise Reject(f"{role} {case}: capture not named by its manifest")
        for entry in m.get("rows", []):
            exchanges = decoded.get(entry.get("capture"))
            if exchanges is None:
                raise Reject(f"{role} {case}: row {entry.get('id')} names an unknown capture")
            hits = [e for e in exchanges if e.xid == entry.get("xid") and e.back == bool(entry.get("back"))]
            if len(hits) != 1:
                raise Reject(f"{role} {case}: row {entry.get('id')} xid {entry.get('xid')} matches {len(hits)} exchanges")
            if bool(entry.get("closed")) != (hits[0].reply is None):
                raise Reject(f"{role} {case}: row {entry.get('id')} xid {entry.get('xid')} "
                             f"{'claims a closed connection but has a reply' if hits[0].reply else 'has no reply'}")
            self.steps[entry["id"], entry["step"]] = hits[0]
            self.exchange_of[entry["step"]] = hits[0]
        self.rows = {e["id"]: e for e in m.get("rows", [])}


# ---- expressions ---------------------------------------------------------------------------------

class View:
    """`req.OP.field` and `res.OP.field` over the first operation of that name; `res.status` is COMPOUND's.

    `rpc` is the RPC header or reply detail (`req.rpc['proc']`, `res.rpc['accept_stat']`) and `names` the
    operation names in order (`req.names[0]`)."""

    def __init__(self, message):
        self.message = message

    @property
    def status(self):
        return self.message.status

    @property
    def tag(self):
        return self.message.tag

    @property
    def count(self):
        """How many operations the message carries (a reply: how many results)."""
        return len(self.message.ops)

    @property
    def last(self):
        """The final operation of the message, the one whose status a reply's COMPOUND status repeats."""
        if not self.message.ops:
            raise LookupError("the message has no operations")
        return self.message.ops[-1]

    @property
    def failed(self):
        """Results whose status is not OK."""
        return sum(op.status != "OK" for op in self.message.ops)

    @property
    def trailing(self):
        """Bytes after the last operation of a call."""
        return self.message.trailing

    @property
    def rpc(self):
        return self.message.rpc

    @property
    def names(self):
        return [op.name for op in self.message.ops]

    @property
    def gss(self):
        """The RPCSEC_GSS fields of the message (RFC 2203 §5): `procedure`, `service`, `seq_num`, `handle`,
        and on a reply to a context creation `result`. Absent on any other flavor."""
        if self.message.gss is None:
            raise LookupError("the message is not RPCSEC_GSS")
        return self.message.gss

    def __getattr__(self, name):
        if name.startswith("_") or name in ("message", "rpc", "names"):
            raise AttributeError(name)
        for op in self.message.ops:
            if op.name == name:
                return op
        raise AttributeError(f"no {name} operation")


class Pair:
    def __init__(self, exchange):
        self.req, self.res = View(exchange.request), View(exchange.reply)


_ALLOWED = (ast.Expression, ast.Subscript, ast.Compare, ast.BoolOp, ast.UnaryOp, ast.BinOp, ast.Attribute, ast.Name,
            ast.Constant, ast.List, ast.Tuple, ast.Call, ast.Load, ast.And, ast.Or, ast.Not, ast.Eq, ast.NotEq,
            ast.In, ast.NotIn, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.BitAnd, ast.Add, ast.Sub, ast.USub)


def evaluate(text, here, steps):
    """A restricted expression over `req`, `res`, `at(step)` and `len`. Never Python's eval."""
    tree = ast.parse(text, mode="eval")
    for node in ast.walk(tree):
        if not isinstance(node, _ALLOWED):
            raise ValueError(f"unsupported syntax {type(node).__name__} in {text!r}")
        if isinstance(node, ast.Attribute) and node.attr.startswith("_"):
            raise ValueError(f"private attribute in {text!r}")
        if isinstance(node, ast.Call) and not (isinstance(node.func, ast.Name) and node.func.id in ("at", "len")):
            raise ValueError(f"unsupported call in {text!r}")
    def at(step):
        if step not in steps:
            raise LookupError(f"step {step} not recorded")
        return Pair(steps[step])
    scope = {"req": here.req, "res": here.res, "at": at, "len": len}
    return eval(compile(tree, "<assert>", "eval"), {"__builtins__": {}}, scope)  # noqa: S307 - whitelisted AST


def expect_reasons(check, got):
    """Why the outcome list `got` is not what the check's expect or expect_any allows."""
    why = []
    if check["expect"] and got != list(check["expect"]):
        why.append(f"outcome {got} != {list(check['expect'])}")
    if check.get("expect_any") and got not in map(list, check["expect_any"]):
        why.append(f"outcome {got} is none of {check['expect_any']}")
    return why


def judge(check, exchange, steps):
    """Reasons the exchange fails a check's expect and assert lists. Empty means it holds."""
    why = []
    if exchange.reply is None:
        # The server closed the connection instead of answering (the manifest's `closed`): the outcome is CLOSED,
        # and only a check that says so explicitly accepts it; a check with no expectation never passes vacuously.
        if check.get("rpc"):
            return ["the connection was closed, no RPC reply"]
        if list(check["expect"]) != ["CLOSED"] and ["CLOSED"] not in map(list, check.get("expect_any") or []):
            return ["the connection was closed and the check does not expect CLOSED"]
        why += expect_reasons(check, ["CLOSED"])
    else:
        rpc = exchange.reply.rpc
        if check.get("rpc"):
            # RFC 5531 §9: the call was accepted but its arguments could not be decoded.
            accepted = rpc.get("accept_stat")
            got = ("DENIED" if rpc.get("reply_stat") else "SUCCESS") if accepted is None else wirecap.ACCEPT.get(accepted, str(accepted))
            if got != check["rpc"]:
                why.append(f"RPC {got} != {check['rpc']}")
        else:
            if rpc.get("reply_stat") or rpc.get("accept_stat"):
                return [f"RPC {rpc}"]
            why += expect_reasons(check, list(wirecap.outcome(exchange.reply)))
    trailing = getattr(exchange.request, "trailing", 0)
    if trailing and not any("req.trailing" in text for text in check["assert"]):
        # wirecap records bytes after the last operation instead of rejecting the call; only a row that
        # asserts them may accept such an exchange.
        why.append(f"{trailing} trailing request bytes and no assert on req.trailing")
    for text in check["assert"]:
        try:
            if not evaluate(text, Pair(exchange), steps):
                why.append(f"assert failed: {text}")
        except (AttributeError, LookupError, TypeError, ValueError) as error:
            why.append(f"assert {text!r}: {error}")
    return why


# ---- rows ----------------------------------------------------------------------------------------

class Result:
    def __init__(self, row, state, reasons=(), deviations=(), own=()):
        self.row, self.state = row, state
        self.reasons, self.deviations = list(reasons), list(deviations)
        self.own = list(own)  # GlideNFS's own declared deviations (state "deviation")

    @property
    def observed(self):
        return self.state in ("verified", "deviation", "mismatch", "unverified")


def pynfs_reasons(row, outcomes):
    if not row["pynfs"]:
        return []
    if outcomes is None:
        return ["pynfs not recorded"]
    why = []
    for code in row["pynfs"]:
        a, b = outcomes.get("linux", {}).get(code), outcomes.get("glidenfs", {}).get(code)
        if a is None or b is None:
            why.append(f"pynfs {code} has no result on {'linux' if a is None else 'glidenfs'}")
        elif a != b:
            why.append(f"pynfs {code}: linux {a}, glidenfs {b}")
        elif b != "PASS" and not row.get("pynfs_waiver"):
            why.append(f"pynfs {code}: both {b} and no waiver")
    return why


def decide(table, case_data, build, spec=None, outcomes=None, external=None):
    """Decide every row of a table. `case_data` is {(case, role): Case} from load().

    `external` maps a row's `legacy` key to "verified" or "observed" for rows a family's older reader
    decides (COMMIT). A row with a case and a `legacy` key must agree with that reader."""
    results, decoded, broken = {}, {}, {}
    for (name, role), data in case_data.items():
        try:
            decoded[name, role] = Decoded(name, role, data, build)
        except Reject as error:
            broken[name, role] = str(error)
    for row in table.rows.values():
        results[row["id"]] = decide_row(table, row, decoded, broken, spec, outcomes, external)
    extra = set()
    for key, dec in decoded.items():
        for rid in dec.rows:
            if rid not in table.rows:
                extra.add((key, rid))
    return results, sorted(extra)


def spec_reasons(row, spec):
    if spec is None:
        return []
    raw = spec.encode() if isinstance(spec, str) else spec  # Duvet offsets count bytes
    why = []
    for position, offset in enumerate(row["offsets"]):
        if offset >= len(raw):
            why.append(f"spec offset {offset} is past the end of the RFC text")
        elif position == 0:  # `quote` starts the first span; the others restate the rule elsewhere
            head = " ".join(raw[offset:offset + 600].decode("utf-8", "replace").split())
            if not row.get("quote") or not head.startswith(" ".join(row["quote"].split())):
                why.append(f"spec offset {offset} does not start with the row's quote")
    if not row["offsets"]:
        why.append("row has no Duvet offset")
    for check in row["check"]:
        rfc = check.get("deviation", {}).get("glidenfs", {}).get("rfc")
        if rfc:
            wanted = " ".join(rfc.split())
            heads = (" ".join(raw[o:o + len(rfc) * 3 + 200].decode("utf-8", "replace").split()) for o in row["offsets"] if o < len(raw))
            if not any(head.startswith(wanted) for head in heads):
                why.append("the GlideNFS deviation's rfc sentence does not open any of the row's spans")
    return why


def error_set_reasons(row, dec, peer):
    """`[row.error_set]` (op, allowed): across every recorded exchange of the case, the operation answers OK or a
    status in `allowed`, nothing else (RFC 8881 §15.2 lists the errors an operation may return). A case that
    never sent the operation proves nothing, so it is a reason too."""
    rule = row.get("error_set")
    if not rule:
        return []
    seen, why = 0, []
    for ex in dec.all:
        for index, op in enumerate(ex.request.ops):
            if op.name != rule["op"] or index >= len(ex.reply.ops) or ex.reply.ops[index].name != rule["op"]:
                continue
            seen += 1
            status = ex.reply.ops[index].status
            if status != "OK" and status not in rule["allowed"]:
                why.append(f"{peer} {rule['op']} xid {ex.xid} answered {status}, outside the error set")
    if seen < rule.get("min", 1):
        why.append(f"{peer} case sent {rule['op']} {seen} times, the row needs {rule.get('min', 1)}")
    return why


def own_deviation(check, ex, steps):
    """Judge GlideNFS's exchange against its declared deviation. Returns (mismatches, deviated)."""
    dev = check["deviation"]["glidenfs"]
    if not judge(check, ex, steps):
        return [f"glidenfs {check['step']} declares a deviation but follows the RFC"], False
    asserts = dev.get("assert", []) + [t for t in check["assert"] if "req.trailing" in t]
    own = judge({"expect": dev["expect"], "assert": asserts, "rpc": dev.get("rpc")}, ex, steps)
    return [f"glidenfs {check['step']} differs from its declared deviation: {w}" for w in own], not own


def legacy_state(row, external):
    return None if external is None else external.get(row.get("legacy"))


def decide_row(table, row, decoded, broken, spec, outcomes, external=None):
    rid, name = row["id"], row.get("case")
    bad = spec_reasons(row, spec)
    if bad:
        return Result(row, "rejected", bad)
    if not name:
        state = legacy_state(row, external)
        if state == "verified":
            return Result(row, "verified", [], ["legacy reader"])
        return Result(row, "unverified" if state else "missing",
                      ["the family's own reader did not verify it" if state else "not observed"])
    if (name, "glidenfs") in broken:
        state = "missing" if broken[name, "glidenfs"].endswith("no evidence.json") else "rejected"
        return Result(row, state, [broken[name, "glidenfs"]])
    glide = decoded[name, "glidenfs"]
    entry = glide.rows.get(rid)
    if entry is None:
        return Result(row, "missing", [f"glidenfs manifest lacks row {rid}"])
    if list(entry.get("offsets", [])) != list(row["offsets"]):
        return Result(row, "rejected", [f"manifest offsets {entry.get('offsets')} != table {row['offsets']}"])
    mismatch, partial, deviations, own = [], [], [], []
    for check in row["check"]:
        ex = glide.steps.get((rid, check["step"]))
        if ex is None:
            partial.append(f"glidenfs has no step {check['step']}")
            continue
        dev = check.get("deviation", {}).get("glidenfs")
        if dev is None:
            mismatch += [f"glidenfs {check['step']}: {w}" for w in judge(check, ex, glide.exchange_of)]
            continue
        lacking = [k for k in GLIDENFS_DEVIATION_FIELDS if not dev.get(k)]
        if lacking:
            return Result(row, "rejected", [f"{check['step']}: a GlideNFS deviation needs {', '.join(lacking)}"])
        bad, deviated = own_deviation(check, ex, glide.exchange_of)
        mismatch += bad
        if deviated:
            own.append(f"{check['step']}: {dev['why']} (ledger: {dev['ledger']})")
    partial += error_set_reasons(row, glide, "glidenfs")
    if "linux" in row["peers"]:
        if (name, "linux") in broken:
            partial.append(broken[name, "linux"])
        else:
            linux = decoded[name, "linux"]
            partial += error_set_reasons(row, linux, "linux")
            lrow = linux.rows.get(rid)
            if lrow is None or list(lrow.get("offsets", [])) != list(row["offsets"]):
                partial.append(f"linux manifest lacks row {rid} with the table offsets")
            for check in row["check"]:
                ex = linux.steps.get((rid, check["step"]))
                if ex is None:
                    partial.append(f"linux has no step {check['step']}")
                    continue
                dev = check.get("deviation", {}).get("linux")
                if dev is None:
                    mismatch += [f"linux {check['step']}: {w} (undeclared deviation)"
                                 for w in judge(check, ex, linux.exchange_of)]
                else:
                    # The request is the row's own; its trailing-bytes asserts bind the deviant reply's judgement too.
                    asserts = dev.get("assert", []) + [t for t in check["assert"] if "req.trailing" in t]
                    deviant = {"expect": dev.get("expect", []), "assert": asserts, "rpc": dev.get("rpc")}
                    lin_bad = judge(deviant, ex, linux.exchange_of)
                    mismatch += [f"linux {check['step']} differs from its declared deviation: {w}" for w in lin_bad]
                    if not lin_bad and judge(check, ex, linux.exchange_of):
                        deviations.append(f"{check['step']}: {dev['why']}")
                    elif not lin_bad:
                        mismatch.append(f"linux {check['step']} declares a deviation but follows the RFC")
    else:
        deviations.append("glidenfs-only: " + row.get("solo", "no Linux counterpart"))
    partial += pynfs_reasons(row, outcomes)
    old = legacy_state(row, external)
    if row.get("legacy") and external is not None and not mismatch and not partial and old != "verified":
        partial.append("the wire evidence verifies it but the family's own reader does not")
    if mismatch:
        return Result(row, "mismatch", mismatch + partial, deviations, own)
    if partial:
        return Result(row, "unverified", partial, deviations, own)
    if own:  # GlideNFS departs from the RFC by decision: observed and judged, never verified
        return Result(row, "deviation", [], deviations, own)
    return Result(row, "verified", [], deviations)


# ---- summary -------------------------------------------------------------------------------------

def counts(table, results):
    verified = sum(r.state == "verified" for r in results.values())
    observed = sum(r.observed for r in results.values())
    return verified, observed, len(table.total_ids)


def line(table, results):
    v, o, t = counts(table, results)
    legacy = sum("legacy reader" in r.deviations for r in results.values())
    deviating = sum(any(not d.startswith("glidenfs-only") and d != "legacy reader" for d in r.deviations) and r.state == "verified"
                    for r in results.values())
    own = sum(r.state == "deviation" for r in results.values())
    return (f"{table.family}: {v} verified / {o} observed / {t} total" + (f" ({deviating} reference deviations)" if deviating else "")
            + (f" ({own} GlideNFS deviations)" if own else "") + (f" ({legacy} by the family's own reader)" if legacy else ""))


def run_family(root, build, family, spec=None, outcomes=None, with_controls=False, external=None):
    """Decide one family. Returns (table, results, extra, red control names)."""
    table = tables()[family]
    data = load(root, table)
    got, extra = decide(table, data, build, spec, outcomes, external)
    red = []
    if with_controls and any(r.state in ("verified", "deviation") and r.row.get("case") for r in got.values()):
        red = list(controls(table, data, build, spec, outcomes, external))
    return table, got, extra, red


def record(root, build, family):
    """Record-time gate: the capture must exist, decode and name this build. Outcomes are judged at readback."""
    table, got, extra, _ = run_family(root, build, family)
    bad = [f"{r.row['id']}: {'; '.join(r.reasons)}" for r in got.values() if r.state == "rejected"]
    if bad or extra:
        raise ValueError(f"{family}: " + "; ".join(bad + [f"unknown row {rid}" for _, rid in extra]))
    if not counts(table, got)[1]:
        raise ValueError(f"{family}: no row was observed")
    print(line(table, got), flush=True)


def run_all(root, build, spec=None, outcomes=None, family=None, with_controls=False):
    """Decide every table. Returns (text, failed). Integrity failures and wrong outcomes both fail."""
    lines, failed = [], False
    for name in tables():
        if family and name != family:
            continue
        table, got, extra, red = run_family(root, build, name, spec, outcomes, with_controls)
        lines.append(report(table, got, extra))
        lines.extend(f"  RED {c}" for c in red)
        failed |= bool(extra) or any(r.state in ("mismatch", "rejected") for r in got.values())
    return "\n".join(lines), failed


def report(table, results, extra=()):
    out = [line(table, results)]
    for r in results.values():
        if r.state in ("mismatch", "unverified", "rejected"):
            out.append(f"  {r.state.upper()} {r.row['id']}: " + "; ".join(r.reasons))
        elif r.state == "deviation":
            out.extend(f"  GLIDENFS DEVIATION {r.row['id']}: {d}" for d in r.own)
        elif r.state == "verified":
            out.extend(f"  DEVIATION {r.row['id']}: {d}" for d in r.deviations
                       if not d.startswith("glidenfs-only") and d != "legacy reader")
    out.extend(f"  UNKNOWN ROW {rid} in {key[0]} {key[1]} manifest" for key, rid in extra)
    return "\n".join(out)


# ---- controls ------------------------------------------------------------------------------------

def _poke(capture, wanted, place):
    """Overwrite one word of the reply in exchange `wanted` (xid, back); `place(reply)` names its offset in the reply.

    Exchanges are matched by xid and direction, as in `_flip`: a capture with a backchannel interleaves the
    server's callback calls with the fore channel, so frames do not alternate call, reply.
    """
    out = bytearray(capture)
    for ex in wirecap.exchanges(capture, True):
        if (ex.xid, ex.back) != wanted:
            continue
        at = ex.reply.base + place(ex.reply)
        old = int.from_bytes(out[at:at + 4], "big")
        out[at:at + 4] = (10006 if old != 10006 else 10008).to_bytes(4, "big")
        return bytes(out)
    raise ValueError("xid not in capture")


def _flip(capture, wanted, to=None):
    """Rewrite the status of the reply operation `wanted` (xid, index, back) and, if last, the COMPOUND status.

    `to` is the status number to write; by default one that differs from the recorded status."""
    out = bytearray(capture)
    for ex in wirecap.exchanges(capture, True):
        if (ex.xid, ex.back) != (wanted[0], wanted[2]):
            continue
        op = ex.reply.ops[wanted[1]]
        old = wirecap.NAME_OF_STATUS.get(op.status, 0)
        new = (to if to is not None else 10006 if old != 10006 else 10008).to_bytes(4, "big")
        base = ex.reply.base
        out[base + op.status_at:base + op.status_at + 4] = new
        if wanted[1] == len(ex.reply.ops) - 1:
            out[base + ex.reply.status_at:base + ex.reply.status_at + 4] = new
        return bytes(out)
    raise ValueError("xid not in capture")


def error_set_victim(dec, op):
    """(xid, index, back) of a recorded `op` result to corrupt: one that ends its reply, else the first."""
    first = None
    for ex in dec.all:
        for index, asked in enumerate(ex.request.ops):
            if asked.name == op and index < len(ex.reply.ops) and ex.reply.ops[index].name == op:
                spot = (ex.xid, index, ex.back)
                if index == len(ex.reply.ops) - 1:
                    return spot
                first = first or spot
    if first is None:
        raise ValueError(f"no recorded {op} to corrupt")
    return first


def _key(entry):
    """What names one manifest entry: the row, its step, the capture and direction it sits in, and its XID."""
    return entry["id"], entry["step"], entry["capture"], bool(entry.get("back")), entry["xid"]


def _entry(data, key):
    """The one manifest entry `key` names; anything else is a control that would tamper with the wrong exchange."""
    hits = [e for e in data.manifest["rows"] if _key(e) == key]
    if len(hits) != 1:
        raise ValueError(f"control: {len(hits)} manifest entries for {key}")
    return hits[0]


def _drop_reply(capture, xid, back):
    """The capture without the reply frame of (xid, back)."""
    for base, data, server in wirecap.frames(capture):
        if int.from_bytes(data[:4], "big") == xid and int.from_bytes(data[4:8], "big") == 1 and server == back:
            return capture[:base - 4] + capture[base + len(data):]
    raise ValueError("reply not in capture")


def _append_exchange(capture):
    """The capture followed by a complete second frame pair, so only the closed call's position can reject it."""
    first = wirecap.frames(capture)[:2]
    if len(first) == 2 and int.from_bytes(first[1][1][4:8], "big") == 1:
        return capture + capture[:first[1][0] + len(first[1][1])]
    return capture + capture[:first[0][0] + len(first[0][1])]


def _gss_seq(capture):
    """Add one to the seq_num inside the first integrity-protected body, leaving the credential alone."""
    parts = wirecap.frames(capture)
    out = bytearray(capture)
    for base, call, back in parts:
        if back or int.from_bytes(call[4:8], "big") != 0:
            continue  # a callback, or a reply
        message = wirecap.decode_call(call)
        if message.gss and message.gss["service"] == "integrity" and "seq_at" in message.gss:
            at = base + message.gss["seq_at"]
            out[at:at + 4] = ((message.gss["body_seq_num"] + 1) & 0xFFFFFFFF).to_bytes(4, "big")
            return bytes(out)
    return None


def controls(table, case_data, build, spec=None, outcomes=None, external=None):
    """Tamper with the recording; each mutation must leave a named row not verified. Yields names.

    Raises ValueError for any mutation a row survives.
    """
    base, _ = decide(table, case_data, build, spec, outcomes, external)
    wired = {rid: r for rid, r in base.items() if r.state in ("verified", "deviation") and r.row.get("case")}
    if not wired:
        raise ValueError(f"{table.family}: no verified rows to control")
    for rid, r in wired.items():
        if r.row.get("pynfs") and outcomes is None:
            raise ValueError(f"{rid}: controls need the pynfs outcomes")

    def must_break(label, mutate, rows):
        data = {k: v.copy() for k, v in case_data.items()}
        mutate(data)
        got, extra = decide(table, data, build, spec, outcomes, external)
        alive = [rid for rid in rows if got[rid].state == base[rid].state]
        if alive and not extra:
            raise ValueError(f"accepted {label}: rows {alive} still {base[alive[0]].state}")
        return label

    for (case, role), data in sorted(case_data.items()):
        rows = [rid for rid, r in wired.items() if r.row.get("case") == case and (role == "glidenfs" or role in r.row["peers"])]
        if not rows or data.manifest is None:
            continue
        name = f"{role} {case}"
        yield must_break(f"drop {name} capture", lambda d, k=(case, role): d[k].captures.clear(), rows)
        yield must_break(f"drop {name} manifest", lambda d, k=(case, role): setattr(d[k], "manifest", None), rows)
        def truncate(d, k=(case, role)):
            n, blob = next(iter(d[k].captures.items()))
            d[k].captures[n] = blob[:-3]
        yield must_break(f"truncate {name} capture", truncate, rows)
        def wrong_build(d, k=(case, role)):
            d[k].manifest["build_sha256"] = "0" * 64
        yield must_break(f"wrong build {name}", wrong_build, rows)
        def swap_offsets(d, k=(case, role)):
            for entry in d[k].manifest["rows"]:
                entry["offsets"] = [o + 1 for o in entry["offsets"]]
        yield must_break(f"wrong offsets {name}", swap_offsets, rows)
        def drop_row(d, k=(case, role), victim=rows[0]):
            d[k].manifest["rows"] = [e for e in d[k].manifest["rows"] if e["id"] != victim]
        yield must_break(f"drop row {rows[0]} from {name}", drop_row, [rows[0]])
        for capture_name, blob in sorted(data.captures.items()):
            if _gss_seq(blob) is not None:
                def gss_seq(d, k=(case, role), n=capture_name):
                    d[k].captures[n] = _gss_seq(d[k].captures[n])
                # RFC 2203 §5.3.2.2: the body's seq_num must equal the credential's. A capture whose
                # body disagrees is not evidence of anything.
                yield must_break(f"tamper {name} {capture_name} GSS body seq_num", gss_seq, rows)
        for rid in rows:
            check = wired[rid].row["check"][0]
            if not (check["expect"] or check.get("expect_any") or check.get("rpc")):
                raise ValueError(f"{rid}: accepted flip, the row's first check has no expected outcome")
            exchange = Decoded(case, role, data, build).steps[rid, check["step"]]
            key = _key(next(e for e in reversed(data.manifest["rows"]) if (e["id"], e["step"]) == (rid, check["step"])))
            if exchange.reply is None:
                continue  # a closed connection has no status to flip; the reopen control below covers it
            # A reply the manifest says was never sent is an exchange the recorder saw closed: claiming it on an
            # answered exchange, or deleting the reply of one, must not leave the row verified.
            def forge(d, k=(case, role), key=key):
                _entry(d[k], key)["closed"] = True
            yield must_break(f"claim {name} closed for the answered {rid}", forge, [rid])
            if not exchange.back:
                def delete(d, k=(case, role), key=key, x=exchange.xid):
                    entry = _entry(d[k], key)
                    d[k].captures[entry["capture"]] = _drop_reply(d[k].captures[entry["capture"]], x, False)
                yield must_break(f"delete the reply of {rid} from {name}", delete, [rid])
                def delete_and_claim(d, k=(case, role), key=key, x=exchange.xid):
                    entry = _entry(d[k], key)
                    entry["closed"] = True
                    d[k].captures[entry["capture"]] = _drop_reply(d[k].captures[entry["capture"]], x, False)
                yield must_break(f"delete the reply of {rid} from {name} and claim it closed", delete_and_claim, [rid])
            if check.get("rpc"):
                def accept(d, k=(case, role), x=(exchange.xid, exchange.back), key=key):
                    entry = _entry(d[k], key)
                    d[k].captures[entry["capture"]] = _poke(d[k].captures[entry["capture"]], x,
                                                            lambda reply: reply.accept_at)
                yield must_break(f"flip {name} accept status of {rid}", accept, [rid])
                continue
            def compound(d, k=(case, role), x=(exchange.xid, exchange.back), key=key):
                entry = _entry(d[k], key)
                # A NULL reply has no COMPOUND status: its whole outcome is accept_stat SUCCESS (RFC 5531 §9).
                d[k].captures[entry["capture"]] = _poke(d[k].captures[entry["capture"]], x,
                                                        lambda reply: reply.accept_at if reply.status_at is None
                                                        else reply.status_at)
            # The COMPOUND status alone: for a reply with results it breaks RFC 8881 §16.2.3 ("must be
            # equivalent to the status of the last operation"), for one without it is the whole outcome.
            yield must_break(f"flip {name} COMPOUND status of {rid}", compound, [rid])
            if not exchange.reply.ops:
                continue
            if wired[rid].row.get("error_set"):
                rule = wired[rid].row["error_set"]
                outside = next(n for name, n in sorted(wirecap.NAME_OF_STATUS.items(), key=lambda kv: kv[1])
                               if n >= 10001 and name not in rule["allowed"] and name != "OK")
                victim = error_set_victim(Decoded(case, role, data, build), rule["op"])
                def stray(d, k=(case, role), x=victim, key=key):
                    entry = _entry(d[k], key)
                    d[k].captures[entry["capture"]] = _flip(d[k].captures[entry["capture"]], x, outside)
                yield must_break(f"stray {name} status outside the error set of {rid}", stray, [rid])
            index = len(exchange.reply.ops) - 1
            def flip(d, k=(case, role), x=(exchange.xid, index, exchange.back), key=key):
                entry = _entry(d[k], key)
                d[k].captures[entry["capture"]] = _flip(d[k].captures[entry["capture"]], x)
            yield must_break(f"flip {name} status of {rid}", flip, [rid])
        for key in sorted({_key(e) for e in data.manifest.get("rows", []) if e.get("closed") and e["id"] in rows}):
            def reopen(d, k=(case, role), key=key):
                _entry(d[k], key).pop("closed")
            yield must_break(f"claim {name} answered, not closed, for {key[0]}", reopen, [key[0]])
            def follow(d, k=(case, role), key=key):
                entry = _entry(d[k], key)
                d[k].captures[entry["capture"]] = _append_exchange(d[k].captures[entry["capture"]])
            yield must_break(f"append a frame after the closed call of {key[0]} in {name}", follow, [key[0]])
    def stranger(d):
        key = next(k for k, v in d.items() if v.manifest and v.manifest.get("rows"))
        d[key].manifest["rows"].append({**d[key].manifest["rows"][0], "id": "ZZ-STRANGER"})
    data = {k: v.copy() for k, v in case_data.items()}
    stranger(data)
    _, extra = decide(table, data, build, spec, outcomes, external)
    if not extra:
        raise ValueError("accepted a manifest row the table does not know")
    yield "unknown row in manifest"


def corrected_spec(inputs):
    """RFC 8881 with its verified errata applied, the text Duvet offsets index (audit.py prepare)."""
    inputs = Path(inputs)
    text = (inputs / "rfc8881.txt").read_text()
    for row in json.loads((inputs / "errata.json").read_text()):
        if row["doc-id"] == "RFC8881" and row["errata_status_code"] == "Verified":
            old, new = (str(row[k]).strip().replace("\r", "") for k in ("orig_text", "correct_text"))
            if text.count(old) != 1:
                raise ValueError(f"ambiguous erratum {row['errata_id']}")
            text = text.replace(old, new)
    return text


def locate(spec, quote):
    """Byte offsets in the corrected spec where `quote` begins, ignoring line breaks and page furniture."""
    raw = spec.encode()
    words = quote.split()
    out = []
    for match in re.finditer(re.escape(words[0]).encode(), raw):
        head = " ".join(raw[match.start():match.start() + len(quote) * 3 + 200].decode("utf-8", "replace").split())
        if head.startswith(" ".join(words)):
            out.append(match.start())
    return out


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    a = sub.add_parser("locate", help="print Duvet offsets of a quote")
    a.add_argument("quote")
    a.add_argument("--inputs", default="target/duvet/inputs")
    b = sub.add_parser("summary", help="print verified/observed/total per family and exit 1 on any mismatch")
    b.add_argument("evidence", type=Path)
    b.add_argument("--build", required=True)
    b.add_argument("--family")
    b.add_argument("--inputs")
    b.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    if args.command == "locate":
        for offset in locate(corrected_spec(args.inputs), args.quote):
            print(offset)
        raise SystemExit(0)
    text, failed = run_all(args.evidence, args.build, corrected_spec(args.inputs) if args.inputs else None,
                           family=args.family, with_controls=args.controls)
    print(text)
    raise SystemExit(1 if failed else 0)
