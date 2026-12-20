"""Attribute statuses to each peer after independent wire and storage readback."""
from commit_wire import require


PEERS = ("candidate", "linux")
OPS = {5: "COMMIT", 10: "GETFH", 22: "PUTFH", 25: "READ", 31: "RESTOREFH",
       34: "SETATTR", 38: "WRITE", 53: "SEQUENCE"}


def placements(data):
    """One placement per error and peer. Prefer direct COMMIT over a prefix or tail."""
    wire = data["commit"]
    common = ("conformance", "live_ext4_operations-capture")
    suites = (*common, "live_ext4_commit_access-capture")
    for field, profiles in (("first", common), ("statuses", suites)):
        require(wire[field].keys() == {f"{suite}/{p}" for p in PEERS for suite in profiles},
                "COMMIT error profile roster")
    for name in ("args", "budget", "limits", "stale", "uncached"):
        require(data[name]["trials"].keys() == set(PEERS), "COMMIT error peer roster")
    writeback = data["writeback"]["trials"]
    require(writeback.keys() == {f"{p}-close-{s}" for p in PEERS for s in ("true", "false")},
            "COMMIT error writeback roster")
    if "overlap" in data:
        require(data["overlap"]["trials"].keys() ==
                {f"{p}-{case}" for p in PEERS for case in ("same", "different")}, "overlap roster")
    return {peer: _peer(data, peer, suites) for peer in PEERS}


def _peer(data, peer, suites):
    result = {}

    def record(code, op=5):
        require(type(code) is int and 0 <= code <= 0xffffffff and type(op) is int and op in OPS,
                "COMMIT error placement")
        if code and (op == 5 or code not in result):
            result[code] = OPS[op]

    wire = data["commit"]
    for suite in suites:
        name = f"{suite}/{peer}"
        codes = wire["statuses"][name]
        require(type(codes) is list and codes and codes[::2] == codes[1::2], "COMMIT status pairs")
        for code in codes:
            record(code)
        if name in wire["first"]:
            first = wire["first"][name]
            require(first == [10071, 10071], "first COMMIT error")
            for code in first:
                record(code)

    args = data["args"]["trials"][peer]
    require(type(args) is list and len(args) == 13, "COMMIT argument roster")
    for row in args:
        require(row["result"] in ("BADXDR", "OK", "GARBAGE_ARGS"), "COMMIT argument result")
        if row["result"] == "BADXDR":  # GARBAGE_ARGS is an RPC rejection.
            record(10036)
    uncached = data["uncached"]["trials"][peer]
    record(uncached["original"])
    record(uncached["retry"])
    for close in ("true", "false"):
        outcomes = data["writeback"]["trials"][f"{peer}-close-{close}"]["outcomes"]
        require(type(outcomes) is list and len(outcomes) == 2 and all(
            o in ("Error(5)", "SameVerifier", "NewVerifier") for o in outcomes), "COMMIT writeback outcomes")
        if "Error(5)" in outcomes:
            record(5)

    if "overlap" in data:
        for case in ("same", "different"):
            outcomes = data["overlap"]["trials"][f"{peer}-{case}"]["outcomes"]
            require(outcomes == (["Error(5)"] * 3 if peer == "candidate" else
                                 ["Error(5)", "NewVerifier", "NewVerifier"]), "overlap outcomes")
            record(5)

    stale = data["stale"]["trials"][peer]
    # A saved handle can fail before, during or after COMMIT. The fresh
    # PUTFH is a separate probe and never establishes a direct error.
    record(stale["status"], stale["terminal"])
    record(stale["putfh"], 22)
    terminal = stale["terminal"]
    committed = stale["commit_status"]
    require((committed is None or type(committed) is int)
            and (terminal, stale["status"], committed) in ((31, 70, None), (5, 70, 70), (10, 70, 0), (10, 0, 0))
            and stale["stale_at"] == (OPS[terminal] if stale["status"] else None), "COMMIT stale placement")
    budget = data["budget"]["trials"][peer]
    require(type(budget) is list and len(budget) == 24, "COMMIT budget roster")
    for row in budget:
        record(row["status"], row["op"])
    for kind in ("operations", "request"):
        row = data["limits"]["trials"][peer][kind]
        record(row["status"], row["terminal"])
    return result
