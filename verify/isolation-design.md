# Tenant isolation and principal binding: design

Status: design only, no code. Written so a later lane can implement each step
test-first. Citations are `file:line` on `origin/main` (cd2573d). RFC section
numbers are from RFC 8881; the RFC text was not available offline when this was
written, so every expected error below must be re-derived from the RFC and
compared with Linux nfsd by the lane that writes the test (AGENTS.md "Write the
failing case first"). Nothing here weakens a recorded red row.

## 1. Threat model

**Tenant.** One tenant is one export: one listener, one `Export { sessions,
volume }` (`server.rs:19-22`). Hosts or VMs inside a tenant are *clients* of
that tenant. Clients of one tenant are mutually trusted for data (they share
the volume) but not for protocol state: one client must not be able to take
over, destroy or impersonate another client's lease, sessions, opens or locks
(RFC 8881 §2.4.3, §8.2.4). Across tenants nothing is trusted.

**Attacker controls.**

1. A VM or guest of tenant A with network reach to the server's listeners
   (all listeners share one address family and often one host).
2. A co-located process on the server host (loopback reaches every port).
3. A client of tenant B that has a legitimate grant for B only.
4. Passive knowledge: anything the protocol discloses to a legitimate client of
   the same export (client ids in LOCK4denied, `locks.rs:307`; owner strings;
   file handles).

**Must never happen.**

- M1. Reach: a peer with no grant for export X completes any RPC that touches X
  state, or learns X's contents, metadata or existence from X's replies.
- M2. Existence leak: replies from export Y distinguish "object exists in X"
  from "does not exist" (today STALE is uniform, `vol.rs:415-423`; keep it).
- M3. State hijack: a principal that did not create a client record can
  replace it (EXCHANGE_ID), confirm or add sessions to it (CREATE_SESSION),
  bind a connection to its sessions, destroy its sessions or client id, or use
  its stateids, by guessing or learning a clientid, sessionid or stateid.
  Disclosure of a clientid (LOCK4denied/LOCKT) must not be sufficient for any
  of these.
- M4. Starvation: one tenant, or an unauthenticated peer of one tenant's port,
  exhausts a process-wide pool (connections, threads, descriptors, writeback
  permits, replay bytes, lock memory, GSS contexts, client records) so that
  another tenant's granted client cannot make progress.
- M5. Stale grant: a revoked grant keeps any live connection or context
  working.

**Out of scope here.** Process compromise: a compromised server process
reaches every export (ARCHITECTURE.md "A process compromise could affect every
export"). Per-tenant processes are the containment answer and the same binary
already supports one export per process (section 5, alt. A). Host and
filesystem aliasing is a launcher duty (TI-21).

## 2. Current state

| Area | What is enforced | Where | Status |
|---|---|---|---|
| Export binding | A connection inherits its listener's export; registries, FHs, stateids, GSS contexts are per export. Foreign session -> BADSESSION, FH -> STALE, open stateid -> BAD_STATEID. | `server.rs:150-176`, `rpc.rs:47-59`, TI-01/05/16 | Enforced, tested (ISO) |
| Client-to-export grant, AUTH_SYS | None. `Peers::contains` accepts one fixed IPv4 address, identical for every export; the AUTH_SYS credential is parsed and dropped (`rpc.rs:155-165`, parse at `rpc.rs:171-183` in the audit numbering). Any loopback process reaches every port. | `server.rs:53-68`, `server.rs:300-308` | **Trusted-fixture only** (SB-T1) |
| Grant, RPCSEC_GSS krb5i | Exactly one source principal and one service principal per listener, checked when the context completes (`krb5i.rs:~213-224`); contexts live in a per-export table (cap 64, 30 s negotiating, 180 s idle); every signed RPC passes the revocation barrier (`rpc.rs:100-111`, `control.rs`). Only krb5i, not krb5/krb5p. | `krb5i.rs:80-110, 140-210` | Enforced for the one principal |
| Principal binding | None. `Client` has no credential (`session.rs:48-57`); `Registry::exchange` (`session.rs:192-236`) and `create` (`:238`, `:451-512`) never compare one; BIND and DESTROY need only the session id (`session.rs:514-545`); `destroy_client` (`:547`) needs only the clientid. | S-6, SB-T2, red: CSESS9, EID5e, EID5g, EID6g | **Missing** |
| Retry by another user | Request identity excludes the RPC credential (`nfs.rs:47`). Disposition S-1: not a bug while every AUTH_SYS user maps to one OS identity. Stays true; see 3.2 for the principal case. | `sessions.rs:325-361` (ignored test) | Open decision (recommended below) |
| Clientid disclosure | Clients ids appear in LOCK4denied (`locks.rs:307`); a clientid plus `serial+1` creates a session on it (`session.rs:476-486`). | SB-T2 | Exploitable with no principal check |
| Connections | 1 reserved slot per export, 256 per export, 512 per process, first-come above the reserve; idle 180 s; one OS thread per connection. Admission happens before any authentication. | `admission.rs:5-60`, `rpc.rs:34`, `server.rs:300-318` | Reserve only (SB-T4) |
| Replay memory | Equal partition, 64 MiB per export, 512 MiB per process. | `space.rs:9-45` | Partitioned |
| Descriptors / catalog | An equal share per export of what the fixed consumers leave of the hard limit. | `kernels/src/descriptors.rs` | Partitioned |
| Writeback permits | 128 per export, 1024 per process, a floor per export of `1024/exports`, the rest first-come (`pool::Pool`). | `writeback.rs:9-11, 94-99` | Floor per export (isolation-3) |
| Locks | 4096 owners, 65,536 ranges per export; 16,384 owner records per process with a floor per export. | `locks.rs:5-9` | Owner records partitioned (isolation-3); ranges per export |
| Client records | 1024 per export, unauthenticated EXCHANGE_ID counts. | `session.rs:210` | Intra-tenant flood (S-8) |
| GSS INIT | Counts against the 64-context table before authentication. A peer that merely reaches the port can fill it for 30 s. | `krb5i.rs:139-166` | **Cross-principal DoS inside a tenant, and pre-grant** |
| Revocation | Launcher pipe revokes a listener's grant durably; drains. | `control.rs`, `revocation.rs` | Per listener only |

Conclusion: with krb5i and one principal per export cross-export reach is
already closed by construction. It is open for AUTH_SYS (any loopback process)
and the pre-authentication surface (threads, GSS table) is shared and
unbounded per source. Inside an export nothing distinguishes two clients.

## 3. Design

### 3.1 Principal and admission (the grant)

One type, two variants, byte-comparable, never parsed after construction:

```
Principal = Gss(exported GSS name bytes)      // krb5i: context source name
          | Peer(attested transport id)       // AUTH_SYS under an attested grant
```

`Principal` is per RPC for GSS (stored in the established `Context` when the
source-name check at `krb5i.rs:~213` passes, then handed to `Call`) and per
connection for `Peer`. It is carried in `Call` (`nfs.rs:11-26`) so every
operation handler can see it. It is never derived from the AUTH_SYS body:
those bytes are client-asserted (uid 0 means nothing), so they stay parsed and
ignored, and all AUTH_SYS callers inside one grant collapse to the export's one
OS identity. That keeps S-1 vacuous and consistent: record it as the
disposition and delete the ignored test; the SEQ_FALSE_RETRY rule becomes
non-vacuous exactly when two *principals* can share a slot, which binding
(3.3) forbids (a slot belongs to a session, a session to one principal).

**Grant.** Each listener is configured with a `Grant` value, not a peer
address:

```
Grant = Krb5i { service: Name, principals: [Name; 1..=64] }
      | Attested { peers: [PeerId; 1..=64] }   // see decision D1
      | Fixture                                  // today's trusted loopback; test builds only
```

- Fail closed: a production build has no `Fixture` variant (cargo feature,
  not a runtime flag); a listener with no grant does not start.
- `Krb5i`: generalise the single `principal` (`krb5i.rs:80-110`) to a set.
  The context records which member authenticated.
- `Attested`: the launcher provisions one listener address per tenant (an
  address alias or network namespace reachable only by that tenant's network)
  and the set of source addresses the platform guarantees unspoofable
  (host-enforced reverse-path filtering on the tap or bridge). The principal
  is `Peer(source address)`. This is exactly as strong as the platform's
  network attestation and no stronger; it must be documented that way, and
  the kernel (3.4) takes the attestation as an input fact, never infers it.
- A peer that fails admission gets no NFS reply. For RPCSEC_GSS the reject
  reason is uniform (today `credproblem` 13 vs `ctxproblem` 14 differ,
  `krb5i.rs` dispatch); unify so a foreign principal and an unknown handle
  are indistinguishable.

**Admission kernel** (pure, `crates/kernels/src/admission.rs`):
`admit(grant, evidence, flavor) -> Admit(Principal) | Deny`. The production
`accept` and `authenticate` call it; the model calls it. No other path may
produce a `Principal`.

### 3.2 Recording, and the RFC checks it enables

Add `principal: Principal` to `Client` (`session.rs:48`), set when the record
is created by EXCHANGE_ID, and copy to `Session` at CREATE_SESSION. The
`Registry::exchange` and `create` bodies keep their structure; a pure
**binding kernel** (`crates/kernels/src/principal.rs`) decides first:

`bind(record: Option<{principal, confirmed, live_state}>, caller: Principal, op) -> Decision`

| Op | Rule | Result |
|---|---|---|
| EXCHANGE_ID, no record | create | Allow, record caller |
| EXCHANGE_ID, confirmed record, same principal | cases 2, 5, 6 as today | Allow |
| EXCHANGE_ID, confirmed record, different principal, lease unexpired and state exists | §2.4.3, §18.35.4 case 3 | CLID_INUSE, record untouched |
| EXCHANGE_ID, confirmed record, different principal, no state or lease expired | §18.35.4 case 3 replace (identity.md EID5e/EID5g) | Allow replace; the old id is STALE_CLIENTID next use |
| EXCHANGE_ID update (UPD_CONFIRMED_REC_A), different principal | §18.35.4 case 9 | PERM, record intact (EID6g) |
| CREATE_SESSION, unconfirmed record, different principal | §18.36.4 phase 3 | CLID_INUSE, no session, A keeps pending id (CSESS9, CSESS6) |
| CREATE_SESSION on a confirmed record, different principal | clientid learned elsewhere | CLID_INUSE (confirm text and Linux) |
| BIND_CONN_TO_SESSION, SEQUENCE implicit bind, DESTROY_SESSION, DESTROY_CLIENTID, caller != recorded principal | **Product invariant, stricter than SP4_NONE** (§2.10.8.3 requires nothing; we act as if every client had SP4_MACH_CRED over these ops) | WRONG_CRED (10082) for session ops, PERM for DESTROY_CLIENTID; error choice to be settled by the Linux comparison. Only the first bind of a connection is checked; later RPCs on a bound connection from another principal of the same grant are allowed (user credentials) |
| Everything else (OPEN, LOCK, READ, ...) | stateids are already qualified by the clientid of the session (`vol.rs:920-923`, §8.2.4) | no principal check; TI-13 adds the cross-client test |

The strict row is the only departure from the RFC. It is justified by M3
(clientid and sessionid disclosure) and costs one byte-slice compare. It is
sound with Linux clients because Linux sends session operations with the
machine credential; the per-user Kerberos case is outside the MVP (grant lists
machine principals only; see D3).

Liveness partners (AGENTS.md "Every refusal has a liveness partner"): the
principal that created a record is always allowed (no self-lockout); an
expired lease or a stateless record never blocks a different principal
(`replace` allowed); a revoked grant releases all of that principal's records
at expiry.

Clientid disclosure itself is required by §18.10.3 and stays; binding makes it
inert. Replacing real clientids with keyed pseudonyms was considered and
rejected (alt. E).

### 3.3 Per-tenant budgets

Rule for every pool: **reserve a floor per export, cap the ceiling, never
evict another export, refuse (not queue) when exceeded**. Refusal is visible:
a counter and an NFS4ERR_RESOURCE/DELAY (state ops) or an accept-time close
(connections), never a silent drop of an already admitted request.

| Pool | Today | Design |
|---|---|---|
| Connections / threads | 1 reserved, 256 cap, first-come | floor `max(2, 512/exports)` (fore + back channel + one spare), cap 256; per-source-address cap (default 8) enforced before spawn |
| Unauthenticated connections | none; 180 s idle | separate small pool per export (default 16) and a pre-auth deadline of 5 s to the first valid RPC, then the normal idle timeout; an admitted connection that fails admission closes |
| GSS contexts | 64 shared by negotiating and active | negotiating contexts capped separately (16 per export, 4 per source address); established contexts never evicted by INIT |
| Client records | 1024, unconfirmed counts | isolation-3: a full table (1024 unconfirmed) sheds the oldest record of the principal holding the most (`principal::pending_victim`); no separate per-principal cap, since the largest holder always pays first (S-8) |
| Sessions, slots, replay bytes | partitioned 64 MiB, grant = reservation | keep; add per-principal session cap (default 64) |
| Opens, lock owners/ranges | per export only | add a process budget partitioned like replay: floor = process/exports, per-export ceiling stays 4096/65,536 |
| Writeback permits | 128 per export, 1024 global first-come | floor `1024/exports`, ceiling 128 (a permit above the floor is revocable at next release, never mid-write) |
| Descriptors | equal share per export (`kernels/src/descriptors.rs`) | keep |

Startup refuses to run if the sum of floors exceeds a process total (as
`Partition::new` does today for replay, `space.rs:21-32`). One pure
**budget kernel** (`crates/kernels/src/budget.rs`):
`acquire(used_by_tenant, used_total, floor, ceiling, total) -> Grant | Deny`
used for connections, permits and lock memory so the three first-come pools
stop being three hand-written variants.

### 3.4 Verus kernels and the Stateright model

Pure kernels, no I/O, called by production and by the model (the repo rule
"model runs the production code"; existing pattern `crates/kernels`):

1. **`admission`** `(grant, evidence, flavor) -> Admit(P) | Deny`.
   Verus, no bound: (a) Admit(P) implies P is in the grant's set and the
   evidence is of the grant's kind; (b) default deny: empty set or evidence of
   the wrong kind or any AUTH_SYS body denies in a Krb5i grant; (c) frame:
   the result depends only on this export's grant, so grants of other
   exports cannot influence it; (d) liveness: every member with valid
   evidence is admitted.
2. **`principal` (binding)** `(record, caller, op) -> Decision`. Verus: (a)
   if caller != recorded principal and the record has live state, no
   Allow-mutate for any op in the table; (b) caller == recorded principal is
   never refused for principal reasons (no self-lockout); (c) the replace
   branch is taken only when the record is stateless or expired; (d) the
   decision is one-to-one with §18.35.4 cases 1-9 (a table lemma over the
   enumerated cases, mutated per row).
3. **`budget`** Verus: (a) a tenant with usage below its floor is granted
   whatever others hold (non-starvation); (b) sum of floors <= total; (c)
   usage never exceeds the ceiling; (d) release then acquire by the same
   tenant succeeds (liveness).
4. **Authorization of object owner** (`(grant, principal, object owner) ->
   Allow | Deny`) is deliberately not built now. In this design all
   principals in a grant map to one OS identity, so the owner is not an input.
   When the uid-mapping lane lands, add the third parameter to kernel 1
   (`authorize`) instead of a new kernel; the shape is reserved here.

**Status (isolation-3): built** as `crates/kernels/tests/isolation_model.rs`: 102,973 states, exhaustive, five mutants red; BIND, SEQUENCE and DESTROY_SESSION by a foreign principal are outside it (D2 waits on a Linux recording).

**Stateright model** (extends the existing session models; runs the three
kernels): 2 exports, 2 principals each (one foreign), actions: connect,
EXCHANGE_ID, CREATE_SESSION, BIND, DESTROY_SESSION, DESTROY_CLIENTID,
lease expiry, revoke, learn-clientid (adversary action: the adversary
principal can name any clientid it has seen disclosed). Properties: (safety)
no state of a record changes under a principal different from the recorded
one while live; no export's state changes by an event admitted on another
export; revocation leaves no live admitted connection after the barrier;
(liveness, named fairness axiom: leases expire, the owner eventually runs)
an owner whose records exist can always eventually re-establish. Verus proves
the decisions with no bound; Stateright checks the composition (histories
across restart, expiry and replacement) that Verus cannot see.

## 4. Minimum effective version and ordering

Each step lists attack sketches. Every test is written first, red on
`origin/main`, and uses the real wire client (`crates/verify`) with two
exports and distinct principals (`verify/kerberos.sh` already makes alice and
bob). Expected results derive from RFC 8881 or invariants M1-M5.

**Step 1: close cross-tenant reach (grant and fail closed).** Smallest set:
(a) production build refuses `Fixture`/AUTH_SYS listeners (no runtime
escape); (b) `Grant` per listener, `admission` kernel, principal set for
krb5i; (c) uniform reject for foreign principal vs unknown context.
- T1.1 (M1) AUTH_SYS client reaches pB with only an A grant, production
  build: connection closed, no reply bytes. (SB-T1)
- T1.2 (M1) bob (granted B only) completes GSS INIT on A's port: reject with
  the same code as an unknown handle; no A state created.
- T1.3 (M1) context handle minted on A replayed on B: reject (TI-04).
- T1.4 (M5) revoke A while a connection is mid-pipeline: the next RPC is
  refused; B keeps working (TI-31 extended to a principal set).
- T1.5 (M2) any reply from an ungranted peer is byte-identical for an
  existing and a nonexistent export port number scan (no reply).

**Step 2: bound the pre-authentication surface (M4).**
- T2.1 N connections to A's port that never speak: B's granted client still
  connects within the floor; A's connection count never exceeds the
  unauthenticated pool; they are closed after 5 s.
- T2.2 64 GSS INITs from one source address: the cap stops at 4; an active
  context on A keeps working throughout and an INIT from alice succeeds.
- T2.3 1024 EXCHANGE_IDs without CREATE_SESSION by one principal: other
  principal's EXCHANGE_ID still succeeds (S-8).

**Step 3: principal binding (M3).** `principal` kernel, `Client.principal`.
- T3.1 B sends EXCHANGE_ID with A's owner, new verifier, A has locks:
  CLID_INUSE, A's locks still held (LOCKT from a third client is DENIED). (EID5e, EID5g)
- T3.2 B updates A's confirmed record: PERM (EID6g).
- T3.3 B confirms A's pending clientid: CLID_INUSE, no session, A's pending
  id still confirmable by A (CSESS9, CSESS6 replay is identical).
- T3.4 B reads A's clientid from LOCK4denied, sends CREATE_SESSION(A.clientid,
  serial+1): CLID_INUSE; no session; A's state unchanged (SB-T2 extra reach).
- T3.5 B holds A's sessionid (disclosure assumed): BIND_CONN_TO_SESSION,
  first SEQUENCE on a new connection, DESTROY_SESSION and DESTROY_CLIENTID all
  refused, A's session still usable (TI-15, S-6/SS19, DS10).
- T3.6 same-principal control cases: A reconnects, rebinds, replaces its own
  record, destroys its own session (no self-lockout).
- T3.7 expired lease and stateless record: B replaces (liveness partner).
- T3.8 stateid hygiene: B uses A's open/lock stateid in READ, LOCKU,
  TEST_STATEID, FREE_STATEID: BAD_STATEID (TI-13).

**Step 4: per-tenant budgets (M4).** `budget` kernel; wire writeback permits
and lock memory to it; floors for connections.
- T4.1 12 exports; exports 1-11 fill their writeback permits; export 12's
  first UNSTABLE WRITE on 128 distinct files still gets floor permits
  (SB-T3a, measured as non-synchronous).
- T4.2 export A creates 4096 lock owners with 1024-byte names: process
  lock memory <= budget and B's LOCK succeeds (SB-T3b).
- T4.3 A and B fill their connection ceilings: C opens fore plus back
  connection (SB-T4).
- T4.4 floors exceeding process totals fail at startup, not at run time.

**Step 5: Stateright model + Verus (M3 composition).** Lands with step 3 for
`principal` and steps 1 and 4 for the others; the model is the gate for the
doc's claims, not a later add-on.

**Later (not minimum).** krb5 and krb5p; per-principal uid/gid mapping and
the `authorize` owner dimension (needs per-thread fs identity, `rustix`
`set_thread_res_uid`, no `unsafe`); real SP4_MACH_CRED (`verify/protection.md`);
per-user Kerberos; uniform error timing; FHEXPIRED (SB-T7, unrelated).

Steps 1 and 3 are the smallest change that closes cross-tenant *state* reach;
step 1 alone closes cross-tenant *data* reach. Do 2 before 3 if a public port
is exposed: it needs no protocol change.

## 5. Alternatives and decisions

**Alt. A, one process per tenant.** Strongest containment (also closes
process compromise), already works with today's binary. Rejected as the
default: the goal is a multiplexed server (256 exports, 512 connections), and
per-process cost dominates for small tenants. Keep it as the deployment choice
for a tenant that needs it; the design must not preclude it. Recommendation:
document it as the high-assurance mode.

**Alt. B, trust AUTH_SYS uid/gid.** Rejected: client asserted, any process
sets it.

**Alt. C, source IP only (today).** Rejected as the grant: spoofable
unless the platform enforces reverse-path filtering, and an address check
cannot name a principal. Kept only inside `Attested`, where the platform
attests it.

**Alt. D, RPC-with-TLS (RFC 9289) or per-tenant mTLS.** Gives a certificate
principal without Kerberos; Linux client support exists (tlshd). Not
rejected on merit: deferred as a third `Principal` variant. It is the likely
answer if guests cannot hold Kerberos keys. Recommendation: evaluate after
step 3; the `Principal` enum and `Grant` already have the shape.

**Alt. E, hide real clientids in LOCK4denied behind a keyed pseudonym.**
Rejected: clients compare the denied owner's clientid with their own; a
pseudonym breaks that unless the requester's own id is passed through, and
binding already makes disclosure harmless (M3 is about authority, not
secrecy). Revisit only if a model finds a use of the clientid beyond the
checks in 3.2.

**Alt. F, bind every RPC, including SEQUENCE, to the session principal.**
Rejected: breaks per-user Kerberos on one session, where the RFC and Linux
use different principals for ordinary operations. The first-bind rule gives
the same protection against session hijack.

**Decisions for the lead (each with a recommendation).**

- **D1: AUTH_SYS in production.** Refuse it entirely, or accept it under an
  `Attested` grant. Recommendation: refuse by default in step 1 (no
  runtime fixture escape); add `Attested` only if the platform cannot give
  guests Kerberos keys or mTLS, and then only with the launcher stating the
  anti-spoofing guarantee. The decision turns on the product's guest
  credential story, which this repo does not own.
- **D2: strict session-op binding beyond the RFC (3.2, strict row).**
  Recommendation: yes. It is the only mitigation for sessionid disclosure and
  costs a compare. Confirm Linux (krb5i and AUTH_SYS) sends the machine
  credential for BIND/DESTROY before shipping; the step 3 tests include a real
  Linux mount (`verify/linux`).
- **D3: scope of "principal" within a tenant.** Grant lists machine
  principals; per-user Kerberos on one session is out of scope until the uid
  mapping lane. Recommendation: accept; record it as a limit in
  ARCHITECTURE.md.
- **D4: S-1 disposition.** Record "all AUTH_SYS callers of a grant map to one
  OS identity, the rule is vacuous", delete the ignored test; re-open when
  the uid-mapping lane adds distinct identities. Recommendation: accept.
- **D5: budget numbers** (floors, per-source caps, 5 s pre-auth deadline).
  Recommendation: ship the defaults in section 3.3, make them constants
  with a `// measured:` comment after the step 4 load run (n>=30,
  p50/p95 with a saturated neighbour per ARCHITECTURE.md "Performance").
- **D6: Fixture removal.** Today every test uses `Fixture`. Recommendation: keep
  it behind a `fixture` cargo feature that release builds and the release
  gate refuse, rather than a runtime flag, so "production" is a build
  property that can be asserted.

## 6. Documentation to change with the code

ARCHITECTURE.md "Who can access a volume?" (grant, principal, limits) and the
isolation bullet under "What would qualify a release?"; `verify/identity.md`
rows CSESS9, EID5e, EID5g, EID6g as the step 3 acceptance; the audit rows
TI-02, TI-11, TI-12, TI-14, TI-15, TI-26, TI-27, S-6, SB-T1..T4 move to
covered only with a recorded red-to-green on the same build.

## 7. Lead decisions (2026-12-20)

- **D1.** Production supports two grant kinds. `Krb5i` (a principal set) for clients that can hold keys. `Attested` for sandbox guests: the platform keeps secrets out of guests, so guests cannot hold Kerberos keys. An Attested listener is reachable only through a host-assigned per-tenant path (a vsock CID, or a per-guest network path the host owns), and the grant names that path. The admission kernel takes the transport evidence as input. AUTH_SYS is accepted only on Attested listeners; any AUTH_SYS body on a Krb5i or unattested listener is denied. The Attested evidence source is part of the implementation lane: name exactly what the host guarantees and test spoofing from another tenant's path.
- **D2.** Strict binding: yes, landed after the Linux client check of which credential Linux uses for session operations.
- **D3.** Machine principals only in the MVP.
- **D4.** S-1 is vacuous under the one-identity mapping (RFC 8881 §2.10.6.1: the replier "is permitted (but not always obligated)" to return SEQ_FALSE_RETRY). It reopens with D1's Attested grant if distinct AUTH_SYS identities are honored.
- **D5.** Ship the default budgets; measure under load later.
- **D6.** The trusted loopback fixture moves behind a cargo feature so it cannot be built into a production binary.
