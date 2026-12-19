# Locks and share reservations across lease expiry

Run each [pinned courtesy test](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_courtesy.py)
separately with the [paired disposable guests](suite.md#live-comparison).
The runner uses a 300-second deadline per driver. A timeout or a warning
keeps the pair red, even when the driver's exit status is zero.

```sh
bash verify/pynfs.sh --courtesy COUR1 "$src" "$CANDIDATE_BIN"
bash verify/pynfs.sh --courtesy COUR7 "$src" "$CANDIDATE_BIN"
```

To recheck either pair, use its private run directory and test ID.

```sh
target/debug/glidenfs-verify suite compare-courtesy "$id" "$run/linux" "$run/second"
```

The [independent checker](../crates/verify/src/suite/traffic/courtesy.rs)
binds each request to a client, session, slot, sequence and matching reply.
It checks the scratch path, advertised lease (Linux 12 seconds, GlideNFS
90), ordered sleep and wakeup messages, absence of intervening requests,
and a lower bound on total driver time. That time includes setup and
cleanup. It cannot measure the exact interval between individual RPCs.

* **COUR1** takes a whole-file write lock, waits for twice the advertised
  lease, then tries LOCKU on that lock and CLOSE on the original OPEN.
  [RFC 8881 §8.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-8.3)
  allows renewal after expiry in some circumstances. If the server has
  discarded the client, [§8.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-8.4)
  allows BADSESSION. The checker requires an expired session to fail at
  SEQUENCE before PUTFH and LOCKU. The upstream warning remains visible.
* **COUR7** opens the same file for writing from 1,000 different clients.
  After the final client's lease plus ten seconds, a new client opens
  the same object for reading with DENY_WRITE. The checker requires all
  1,001 identities and filehandles to match the intended relationships.
  The final OPEN may return DELAY before success on a fresh sequence.
  [RFC 8881 §8.4.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-8.4.1)
  describes the release of conflicting state after expiry. Clients open
  the file sequentially, so this test does not prove that all 1,000
  reservations were live simultaneously or pinpoint the time of revocation.

## Recorded observations

Both original tests ran against Linux fixture
`508ec98a9c3eb91a9d3ab6d5231887c20d7279056a13720eeebd12a90c607c36`
and GlideNFS
`83f76bfcc27e35ae48bc275d2529f9434562fbee345c5bd6b376eaa61f0fc643`.
These runs used an isolated copy of the runner during integration.
The integrated verifier rechecked both captures.

| Capture | Linux nfsd | GlideNFS | Paired verdict |
| --- | --- | --- | --- |
| `pynfs.rUQhpZoF` · COUR1 | LOCKU and CLOSE succeeded after a 24-second wait | SEQUENCE returned BADSESSION after a 180-second wait. Neither LOCKU nor CLOSE ran | Fails with upstream warning |
| `pynfs.XRqdkYku` · COUR7 | After a 22-second wait, one OPEN returned DELAY before success | After a 100-second wait, the first conflicting OPEN succeeded | Pass |

Unit tests reject short or interrupted waits, changed leases, mismatched
sequences and out-of-order events. Separate local mutations of the
Linux captures changed the lock type and state, CLOSE, client identities,
sleep records, share access, DENY_WRITE, OPEN mode, retry and completion
records. The checker rejected all 18 modified captures.
