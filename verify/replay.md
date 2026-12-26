# Sequence slot replay

The [kernel](../crates/kernels/src/session_replay.rs) decides whether a
request on a slot runs, replays or is refused (RFC 8881 §2.10.6.1,
§2.10.6.1.3.1, §2.10.6.2). Verus checks the specified slot transitions. The [Stateright model](../crates/kernels/tests/session_replay_model.rs)
calls the same functions and checks the protocol around them.

```sh
RUSTUP_TOOLCHAIN=1.99.1 CARGO_TARGET_DIR="$PWD/target/verus" \
    cargo verus verify --locked -p glidenfs-kernels
cargo test --locked -p glidenfs-kernels --test session_replay_model -- --nocapture
```

## What each check covers

Verus covers every slot phase, every 32-bit sequence ID including wrap, and
both values of the request-equality and caller-equality inputs: a retry by another caller is a false retry whatever the cached reply or request bytes. A new request requires the
next serial and an idle slot. Retries of a finished request replay or
report uncached. A changed retry is refused and a running duplicate is
delayed. A retired slot stays retired. The remaining IDs are misordered.

The production `record_reply` helper clears the reusable buffer and
stores the entire request, followed by the exact suffix only when
requested. Verus checks both the resulting bytes and replayability.
A lone SEQUENCE remains replayable without a suffix. The proof assumes
the supplied request, suffix and count. Caller locking, request equality
and encoding the reply are outside it.

Stateright covers one slot and one client with three operations in order,
starting at New or at 0xFFFFFFFE so the IDs wrap (0xFFFFFFFF, 0, 1). The
network may duplicate one message and lose two. The adversary injects one
changed request on the ID the server has accepted, whether it is still
executing or finished. It checks at most one execution per ID,
that replies carry the original result, and that the client completes. Completion means a result for a request that
asked for caching (or a lone SEQUENCE), and a result or NFS4ERR_RETRY_UNCACHED_REP
for one that did not (§2.10.6.1.3). Finish calls the production helper on a nonempty buffer. A single
byte identifies the request and the execution number represents its
result. The model checks the retained bytes independently and compares
the resulting phase to `finished`. Executions are recorded when the server
acts on a `Run` verdict, as production does; the properties check that log
against the client's own requests and replies, and the negative control shows
a double run is caught. It
does not cover more than one slot or session, retirement, or a delayed
duplicate that survives 2^32 operations on one slot.

## Negative controls

A deliberate fault is a patch, `crates/<crate>/faults/<name>.patch`, named in
that crate's `faults.list`; production source holds none. The runner applies
each to a copy of the tree and requires what its header names to go red: the
prover, kernel tests, tests of glidenfs-prepare, a scenario of the state model with the properties and
witnesses it names, wire tests, the owners sweep or gate, or the power-cut
harness. `GREEN` means the checks ran and did not refuse the fault; a missing tool
(`FAIL NO-VERUS`, `NO-KDC`, ...) or a run with no verdict (`FAIL NOT-RUN`) fails the run.
`--check` asks only that each patch applies and compiles.

```sh
verify/faults.sh                              # every fault
verify/faults.sh mut_replay_executes_twice    # one
verify/faults.sh --check                      # every fault applies and compiles
```

`mut_replay_executes_twice` makes a finished request's retry run again.

`mut_replay_ignores_principal` makes a retry by another caller get the
cached reply. Verus reports the `Replay` and `RetryUncached` postconditions
failing, `a_retry_by_another_caller_is_a_false_retry` fails in the kernel
test, and the wire tests `a_retry_by_another_user_is_a_false_retry`
(`tests/properties/sessions.rs`) and `a_retry_by_another_principal_is_a_false_retry`
(`tests/krb5_state_protection.rs`, under `verify/kerberos.sh`) fail.

For `mut_replay_executes_twice`, Verus reports the `Run` and `Replay` postconditions failing. The model's
`replay_holds` fails and `control_counterexample` prints a trace that
executes one ID twice.
