# Sequence slot replay

The [kernel](../crates/kernels/src/session_replay.rs) decides whether a
request on a slot runs, replays or is refused (RFC 8881 §2.10.6.1,
§2.10.6.1.3.1, §2.10.6.2). Verus proves each verdict is exactly the RFC
rule. The [Stateright model](../crates/kernels/tests/session_replay_model.rs)
calls the same functions and checks the protocol around them.

```sh
RUSTUP_TOOLCHAIN=1.99.1 CARGO_TARGET_DIR="$PWD/target/verus" \
    cargo verus verify --locked -p glidenfs-kernels
cargo test --locked -p glidenfs-kernels --test session_replay_model -- --nocapture
```

## What each check covers

Verus covers every slot phase, every 32-bit sequence ID including wrap, and
both values of the request-equality input. It proves: a request runs exactly
when its ID is one more than the slot's and nothing else is executing on the
slot; a started or finished slot is no longer "new" for that ID (one execution
per ID); a retry of a finished request replays or reports uncached; a changed
request is a false retry; a retry of a running request is delayed; every
other ID is misordered. It does not cover the request-byte comparison, reply
bytes, locking, or that the caller commits the phase it was told to.

Stateright covers one slot and one client with three operations in order,
starting at New or at 0xFFFFFFFE so the IDs wrap (0xFFFFFFFF, 0, 1). The
network may duplicate one message and lose two. The adversary injects one
changed request on the executing ID. It checks at most one execution per ID,
that replies carry the original result, and that the client completes. It
does not cover more than one slot or session, retirement, or a delayed
duplicate that survives 2^32 operations on one slot.

## Negative control

`mut_replay_executes_twice` makes a finished request's retry run again.

```sh
RUSTUP_TOOLCHAIN=1.99.1 CARGO_TARGET_DIR="$PWD/target/verus" \
    cargo verus verify --locked -p glidenfs-kernels --features mut_replay_executes_twice
cargo test --locked -p glidenfs-kernels --features mut_replay_executes_twice \
    --test session_replay_model -- --nocapture
```

Verus reports the `Run` and `Replay` postconditions failing. The model's
`replay_holds` fails and `control_counterexample` prints a trace that
executes one ID twice.
