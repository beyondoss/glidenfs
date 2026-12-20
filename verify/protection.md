# EID50 state protection

Run the [pinned case](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/st_exchange_id.py#L71-L94)
alone in the [paired guests](suite.md#live-comparison). To replay, set
`run` to the preserved comparison directory. Both commands should report
failure for the builds below.

```sh
bash verify/pynfs.sh --protection "$src" "$CANDIDATE_BIN"
target/debug/glidenfs-verify suite compare-protection "$run/linux" "$run/second"
```

The [checker](../crates/verify/src/suite/traffic/protection.rs) requires
the exact default driver arguments. The pinned
[driver](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/testserver.py#L82)
defaults to `sys`. The
[environment](https://github.com/linux-nfs/pynfs/blob/e315fb80532a0d304d5abc8b5cd2801c00a4fe4e/nfs4.1/server41tests/environment.py#L119-L134)
sets AUTH_SYS on the client, and EID50 supplies no credential override.
This establishes the driver configuration. The trace begins above the
RPC envelope and cannot independently establish the credential on the wire.

The single EID50 EXCHANGE_ID must match the setup verifier, timestamp and
implementation ID and use the EID50 owner prefix. The checker compares
the exact SP4_SSV bitmaps, both ordered algorithm lists, window of four
and two requested handles. It checks the operation and compound statuses
together and requires a direct transition to unprotected fixture cleanup.
Setup and cleanup create their own sessions. Neither is the EID50 session.

## Observed failures

Both drivers exited zero while the upstream tables each reported one
failure. Neither reached SET_SSV.

| Fixture SHA-256 | EXCHANGE_ID |
| --- | --- |
| Linux `508ec98a9c3eb91a9d3ab6d5231887c20d7279056a13720eeebd12a90c607c36` | `NFS4ERR_ENCR_ALG_UNSUPP` |
| GlideNFS `83f76bfcc27e35ae48bc275d2529f9434562fbee345c5bd6b376eaa61f0fc643` | `NFS4ERR_NOTSUPP` |
| GlideNFS `a1c509cc1db76f97ec1970d036653d4d044497d44e246b93ec2bc91e32b40107` | `NFS4ERR_INVAL` |

[RFC 8881 §18.35.3](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.35.3)
requires the client to request SP4_SSV with RPCSEC_GSS integrity or privacy.
AUTH_SYS violates that precondition. The section does not prescribe a unique
status for this mistake. [§15.2](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.2)
excludes NOTSUPP for EXCHANGE_ID. For an otherwise well-formed request with
an invalid protection choice, [INVAL](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.1.1.4)
is a defensible rejection.

[ENCR_ALG_UNSUPP](https://www.rfc-editor.org/rfc/rfc8881.html#section-15.1.13.3)
indicates that no offered encryption algorithm was supported. EID50 offers
the required id-aes256-CBC after a placeholder. The Linux response alone
cannot establish correct negotiation or server support.

## Independent rejection check

Run `glidenfs-verify conformance "$CANDIDATE_BIN"`. The verifier sends
two AUTH_SYS requests with the same owner as a pending client, a different
verifier and either SP4_MACH_CRED or SP4_SSV. The latter contains only a
standard hash and cipher. Both peers returned INVAL for SP4_MACH_CRED.
For SP4_SSV, Linux still returned ENCR_ALG_UNSUPP and the revised server
returned INVAL. Both allowed CREATE_SESSION for the original client.
The server regression also covers trailing bytes, truncated arguments,
invalid implementation IDs and empty SSV algorithm lists or window.

## Missing positive evidence

The server accepts a structurally valid SP4_MACH_CRED offer on the
integrity-only export, notes the principal and enforces the operations of
RFC 8881 18.35.3 it can (`tests/krb5_state_protection.rs`, over a real
Kerberos session). SP4_SSV still returns NOTSUPP. For SSV a separate fixture needs an isolated RPCSEC_GSS principal,
integrity or privacy, and independent RPC evidence of the credential and
service. Verify the selected algorithms, operation bitmaps, window and
handles, then confirm the client with the same machine credential on its
first CREATE_SESSION. The pinned case merely prints the
[SET_SSV](https://www.rfc-editor.org/rfc/rfc8881.html#section-18.47)
result. Require explicit success and a subsequent protected operation
before crediting the handshake. This AUTH_SYS comparison remains red.
