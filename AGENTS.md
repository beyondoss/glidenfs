# Engineering principles

1. **Design first.** Get new designs reviewed and approved before coding. Surface tradeoffs.
2. **Prove correctness.** Write the failing case first. Require independent end-to-end evidence. Check the RFC and Linux nfsd. Model the production state transitions.
3. **Question every requirement.** Justify each part. Delete, simplify, optimize, then automate.
4. **Compose simple parts.** Prefer standards. Give each concept one home. Remove superseded paths.
5. **Use idiomatic, safe Rust.** Encode invariants in types. Use newtypes for distinct IDs, enums for runtime states and typestate when the compiler can enforce sequencing. Return typed errors.
6. **Secure by construction.** Scope authority by tenant. Fail closed. Make retries safe and partial failures recoverable.
7. **Design for performance.** Do less work. Optimize the measured bottleneck. Measure again.

Update docs with behavior changes.
