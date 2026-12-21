# Engineering principles

- **Design first.** State the invariant, tradeoffs and how to test the decision. Justify each part. Delete, simplify, optimize, then automate.
- **Compose simple parts.** Prefer standards. Give each concept one home. Remove superseded paths.
- **Write safe, idiomatic Rust.** Forbid unsafe code. Use newtypes for distinct IDs, enums for runtime states, typestate for sequencing the compiler can enforce and typed errors for failures.
- **Isolate tenants by construction.** Scope authority to the tenant. Fail closed. Make retries safe and partial failures recoverable.
- **Measure performance.** Do less work. Measure the bottleneck under realistic load, optimize it and measure again.

## Proving NFS behavior

- **Start from the standard.** Run `mise run verify:requirements` and read `target/duvet/worklist.md`. Check XDR, updates, verified errata and prose Duvet misses. Split independent obligations. Explain applicability using negotiated capabilities.
- **Write the failing case first.** Derive expectations independently from the RFC. Generate cases from pinned tables where possible. Compare wire replies and side effects with Linux nfsd and real clients. Resolve differences against the standard. For durability, recover and check bytes and metadata after actual GlideFS interruptions.
- **Verify production code.** Use Verus for critical decisions and Stateright for bounded histories through the same Rust transitions. State assumptions and limits. Test the verifier with deliberate regressions and missing, corrupt or stale evidence.
- **Batch related work and verify each rule independently.** Share runs across rules. For each verdict, link the RFC, implementation, independent test, required proofs and observed outcome to the exact server and verifier build. Recheck the recorded evidence. Links, aggregate passes, skips, timeouts and unexplained differences leave the rule open.

Follow the [verification method](verify/methodology.md) and [recording guide](verify/duvet/README.md). Keep raw evidence private. Update [results](verify/results.md) and the [next action](verify/protocol.md) with behavior changes.

## Tests

- **Test through the protocol.** A new test drives the real server with COMPOUNDs, in process through the dispatcher (`crates/glidenfs/src/nfs/tests`) or over RPC (`crates/glidenfs/tests`), or with a real Linux client in a recording. Do not add unit tests of internal functions. The exception is a decoder edge case no wire test can reach; its doc comment says why.
- **Prove pure decisions in kernels.** Put the decision in `crates/kernels`, prove it with Verus, and keep a mutant that a test calling the real kernel turns red.
- **Derive the expectation from the RFC.** Quote the section and sentence in the doc comment, and write the expected outcome before reading the code path. Name the audit row the test covers. The test must fail if that behavior changes.
- **Keep tests lean.** Extend an existing test rather than duplicating it, and use a table for repeated cases. Do not write tests that only check for no panic, read back a value just set, or exercise constants, std or derives.
- **Kill mutants with tests.** Never delete production code to kill a mutant. A gate that only matters under concurrency needs an interleaving test. A mutant is equivalent only when no input, state or timing can observe it, and the entry argues why.
