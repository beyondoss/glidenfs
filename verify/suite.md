# Upstream NFSv4.1 conformance tests

The independent [linux-nfs/pynfs client](https://github.com/linux-nfs/pynfs/tree/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e) checks both servers over TCP using AUTH_SYS with UID and GID 1000. Matching verdicts establish agreement on these assertions only. They cannot establish identical replies, full RFC coverage, restart behavior or compatibility with every NFS client.

| Runner option | Cases | What it covers | Recheck command after `suite` |
| --- | ---: | --- | --- |
| No option (smoke) | 15 | COMPOUND, EXCHANGE_ID, session lifecycle, SEQUENCE, replay, reclaim completion, OPEN and RENAME | `compare` |
| `--baseline` | 101 | Smoke plus 86 cases including client replacement, bounded channel limits, replay of RENAME, security info, locks, current stateids, anonymous I/O and share state | `compare-baseline` |
| `--expanded` | 107 | Baseline plus six cases using a precreated directory and regular file for PUTFH, LOOKUPP, RENAME and VERIFY | `compare-expanded` |
| `--extended` | 113 | Expanded plus LKPP1a, PUTFH1a, RNM2a and RNM3a on a symlink, COUR4 on compatible share reservations and SEQ4 on implicit binding | `compare-extended` |
| `--lease` | 5 | Separate checks of expired locks, share reservations and unconfirmed client records | `compare-lease` |
| `--callbacks` | 2 | CB_NULL with a transient program number and the registered callback version | `compare-callbacks` |
| `--binding` | 1 | DESTROY_SESSION on a second connection before and after SEQUENCE | `compare-binding` |
| `--tree` | 16 | LOOKUPP, PUTFH and RENAME checks with preexisting FIFOs, sockets and device inodes | `compare-tree` |

## Live comparison

Each server has a 300-second lifetime limit. Each driver has a 180-second
wall-clock deadline, including cleanup. The optional `--lease` profile raises
those bounds to 780 and 660 seconds per side. Timeouts fail the run and do
not count as latency measurements.

Run as an unprivileged user from the project root. Use the [Linux fixture prerequisites](linux/README.md). The external suite needs Git, GNU coreutils and Python with setuptools, gssapi, ply and either xdrlib or xdrlib3. On Python 3.13 use xdrlib3. These dependencies are specific to the upstream driver. Offline replay and normal Cargo checks need no Python.

The Mise tasks look for a Git object store under `target/pynfs-src` or the path in `PYNFS`. For a new workspace fetch the pinned commit once. No checkout or modifications to upstream are required. Recreate these inputs after `cargo clean` if they live under `target`.

```sh
cargo build --locked -p glidenfs-verify
pin=$(target/debug/glidenfs-verify suite pin)
src=$PWD/target/pynfs-src
git -C "$src" init -q
git -C "$src" fetch --depth=1 https://github.com/linux-nfs/pynfs.git "$pin"
```

Use an environment that already provides the dependencies, or set one up under `target`. On Debian 13, python3-venv and python3-gssapi provide the virtual environment and the native GSSAPI module. Building gssapi from source instead requires Python headers, a C compiler and Kerberos development tools including krb5-config.

```sh
/usr/bin/python3 -m venv --system-site-packages target/pynfs-env
export PATH="$PWD/target/pynfs-env/bin:$PATH"
python3 -m pip install setuptools==78.1.1 ply==3.11 xdrlib3==0.1.1
python3 -c 'import gssapi, setuptools, ply, xdrlib3'
```

Check the fixture first. This launches two independent Linux nfsd guests. It explicitly reports a Linux control even when both pass.

```sh
export TMPDIR=/dev/shm
bash verify/pynfs.sh --extended "$src"
```

To compare a candidate, pass a **trusted local executable** as the second argument. It runs under your account with ordinary host permissions. The driver invokes it as `BIN 127.0.0.1 PORT VOLUME_ROOT 127.0.0.1`. It must bind the supplied loopback address and port, print `READY` on its own line after startup and remain running until terminated. Both fixtures receive a fresh `v000/suite-<random>/tmp` directory. Upstream removes entries under that directory. The command never accepts an existing export or an arbitrary server address.

```sh
bash verify/pynfs.sh "$src" "$CANDIDATE_BIN"
bash verify/pynfs.sh --expanded "$src" "$CANDIDATE_BIN"
bash verify/pynfs.sh --extended "$src" "$CANDIDATE_BIN"
bash verify/pynfs.sh --lease "$src" "$CANDIDATE_BIN"
```

The runner verifies the archived source and registry hashes, builds the xdr, rpc and nfs4.1 components separately and runs the same test list against each fixture. Both `--expanded` and `--extended` seed `tree/file` and `tree/dir` alongside `tmp`. The latter adds a relative symlink `tree/link` pointing to `file`. The runner checks these objects on the candidate after shutdown. Preserve rejected runs. Evidence is private and includes server and client logs, scratch files, the generated bindings and the pinned source under the printed `target/pynfs.*` directory.

Both `mise run verify:control` and `mise run verify` use the **113-case extended profile**. The 107-case list remains available to reproduce earlier comparisons. COUR4 checks two clients holding compatible write opens that deny reads. SEQ4 uses the same client's new TCP connection. It checks acceptance of SEQUENCE on that connection, leaving explicit binding, principal changes and reconnect recovery untested.

Run `--lease` separately. Each case waits for the server's advertised lease plus ten seconds. With Linux at 12 seconds and a candidate at 90 seconds, the two drivers spend about 612 seconds asleep in total. Both servers must keep the transport open during each wait. COUR2 checks a conflicting lock after expiry. COUR3, COUR5 and COUR6 check conflicting opens after expiry. EID9 checks that CREATE_SESSION works inside the lease and returns STALE_CLIENTID for a separate unconfirmed record after expiry. These cases check outcomes after a delay. They cannot establish the precise expiry instant, renewal under concurrent traffic or recovery across restarts.

The verifier requires four matching sleep and wakeup pairs from the courtesy cases. EID9 sleeps directly without logging that interval. On each side the runner measures total driver time in centiseconds using Linux `/proc/uptime`. The lease gate requires this duration to cover at least five full waits, including EID9. Captures missing `elapsed-centiseconds` cannot satisfy that gate. The measured interval includes driver setup and cleanup.

[RFC 8881 §8.4.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-8.4.3) permits a server to release locks at expiry or keep them until a conflict. Expired locks must yield to conflicting requests in either case. [§18.35.4](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.35.4) recommends removing unconfirmed records after a lease. The EID9 gate requires Linux's observed behavior for that recommendation.

To recheck a pair from that directory without starting either server, set `RUN` to its path and run

```sh
target/debug/glidenfs-verify suite compare-extended "$RUN/linux" "$RUN/second"
```

Choose the recheck command in the table for the profile you ran. The [upstream driver](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/testserver.py#L353-L374) can return zero when tests fail. The Rust verifier requires one PASS for every selected ID and function on both sides, exact totals, complete setup and cleanup diagnostics, matching scratch names, distinct ports and consistent roles. Even matching failures, warnings or skips reject the run. SECNN2 and CSESS26 print two extra records, checked strictly for the AUTH_SYS fixture. The verifier accepts blank diagnostic lines only immediately after the expected COUR3–6 messages. A candidate must leave its scratch directory empty. The logs and hashes are local evidence. Anyone able to edit them can change the record. The Linux launcher hash does not identify a kernel image.

## Callback probes and connection binding

These opt-in profiles run the unchanged driver with `--showtraffic`. Both comparisons **failed** on 2026-12-18 UTC with Linux nfsd 6.12.74+deb13+1-amd64, Python 3.13.5 and candidate SHA-256 `f36c23a471b0bbe64e41611d857cc808721c6924e8bb50e589ba6acd24131338`. Run each command separately. An individual capture can pass while the comparison exits nonzero.

| Command | Linux nfsd | Candidate |
| --- | --- | --- |
| `bash verify/pynfs.sh --callbacks "$src" "$CANDIDATE_BIN"` | 0/2. Backchannel flag set, no CB_NULL observed within either ten-second wait. | 0/2. Flag clear, no CB_NULL observed. |
| `bash verify/pynfs.sh --binding "$src" "$CANDIDATE_BIN"` | 0/1. The first DESTROY_SESSION returned NFS4_OK. The test stopped there. | 1/1. The first request failed with CONN_NOT_BOUND_TO_SESSION. SEQUENCE and the second request succeeded. |

[CSESS20 and CSESS21](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_create_session.py) install temporary RPC checks. The verifier requires exactly one report each of program `0x40000004` and version `1` in the observed test order. Setup, CSESS21 and cleanup use program `0x40000000`. All four sessions request AUTH_NONE for callbacks. Each must negotiate a backchannel and log one CB_NULL handler invocation between its CREATE_SESSION request and the next EXCHANGE_ID or end of trace. This rejects a missing setup probe followed by a late callback during CSESS21. [CB_NULL](https://www.rfc-editor.org/rfc/rfc8881.html#section-19.1) carries no session ID. These timing checks are specific to this fixture and cannot establish session identity, validate the callback reply or exercise CB_COMPOUND.

[DSESS9001](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_destroy_session.py) checks both DESTROY_SESSION replies. The verifier additionally checks the intervening SEQUENCE result. [RFC 8881 §18.37.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.37.3) requires an associated connection. [§15.2](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.2) lists CONN_NOT_BOUND_TO_SESSION as a valid error for DESTROY_SESSION. The gate retains that upstream expectation despite the Linux result.

## Existing special files

Run `bash verify/pynfs.sh --tree "$src" "$CANDIDATE_BIN"` with a trusted
Linux executable and the OpenBSD version of netcat installed. Both
servers run inside disposable guests on ext4 mounted with `nodev`.
The guest creates the four special inodes and verifies their identity
and attributes after the suite. The candidate permits metadata lookup
and rejects data opens for these types. Creation of special files
over NFS remains outside this profile.

## Selection and gaps

The [inventory](pynfs.tsv) names every registered test once. Each live run compares all 266 IDs and flag lists against the pinned driver's `--showcodesflags`. Test names, dependencies and fixture requirements come from the [registered modules](https://github.com/linux-nfs/pynfs/tree/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests). The five declared dependencies are CSESS6 on CSESS9, GETDINFO1 on GETDLIST1 and LAYOUTRET1–3 on GETLAYOUT1. None run implicitly.

```sh
target/debug/glidenfs-verify suite inventory
target/debug/glidenfs-verify suite cases
target/debug/glidenfs-verify suite baseline-cases
target/debug/glidenfs-verify suite expanded-cases
target/debug/glidenfs-verify suite extended-cases
target/debug/glidenfs-verify suite lease-cases
target/debug/glidenfs-verify suite callback-cases
target/debug/glidenfs-verify suite binding-cases
target/debug/glidenfs-verify suite tree-cases
```

The expanded list appends `seeded` to the baseline groups `smoke` and `normal`. The extended list appends `extended`. The driver chooses execution order. The 113 extended, 16 tree, five lease, two callback probe and one binding cases are disjoint. **129 cases remain outside these profiles**. Of these, 18 target v4.2 and 111 need other fixtures, review or independent assertions. No excluded case earns a pass.

| Group | Count | Reason for exclusion |
| --- | ---: | --- |
| v4.2 | 18 | ALLOC and XATT declare version 2 or later. COPY5 uses COPY and FFLS2–4 call LAYOUTSTATS without a version filter. |
| pNFS | 37 | Data-server roles, block, file or flex layouts and device discovery need a pNFS topology. FFLS1 reports via LAYOUTRETURN. |
| delegation, callbacks | 14 + 1 | Grants, recalls and CALLBACK1 lock notification need CB_COMPOUND. DELEG4 explicitly requests no grant and runs. |
| cross-principal, GSS | 11 + 3 | A single squashed identity cannot test principal collisions, mixed callback credentials or SSV. |
| courtesy, recovery | 1 + 11 | COUR1 expects an uncontested lock to survive two lease periods. Reboot tests require a restart helper and persistent server state. |
| special-node, cross-fs | 5 + 1 | Creation of sockets, devices and FIFOs or a separate mount. RNM1a creates an absolute symlink. |
| stress | 4 | Large slot allocations, repeated client creation or layout stress require separate resource limits. |
| negative | 22 | Outside ordinary operation tests. Includes invalid encodings, version and flag errors, fabricated identifiers, reserved names and excessive requests. |
| stub | 1 | DSESS9006 creates a session but never performs the locking test its name describes. |

## Historical controls

```sh
cargo run --locked -p glidenfs-verify -- suite replay
```

[Saved tables](fixtures/suite) from disposable Linux nfsd and NFS-Ganesha VFS 4.3 trials on 2026-12-18 UTC retain only the final upstream output tables and totals. Linux and Ganesha passed after grace. A Ganesha invocation during grace returned six failures and exited zero. The replay must reject that result. Historical controls deliberately carry no fresh server or candidate verdict.

The same date's [Linux baseline](fixtures/suite/baseline-linux.txt) and [early candidate](fixtures/suite/baseline-milestone.txt) preserve upstream stdout for Rust regression tests. Linux passed 101/101. Candidate SHA-256 `d7e0470de88ceda5380c928acb2e77f559f43e890f81e4a8c28e33f40eb35ee3` passed 66/101 despite passing all 15 smoke tests. On the expanded list [the same binary](fixtures/suite/expanded-milestone.txt) passed 70/107. [Linux](fixtures/suite/expanded-linux.txt) passed 107/107 in both control runs. LKPP1r and VF1r exposed two more failures. Use live captures for any later binary.
