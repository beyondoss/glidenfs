//! The RPCSEC_GSS back channel of a krb5i export over a real Kerberos
//! listener (RFC 8881 §§2.10.8.2, 18.36.3, 20.8; RFC 2203 §§5.3.1, 5.3.3;
//! rows SS2 and BC4). The client side of every frame is written from the RFCs.
//! Run under `verify/kerberos.sh`; without the realm the listener never starts
//! and the tests fail.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![cfg(feature = "krb5i")]

mod support;

use libgssapi::context::SecurityContext;
use std::{
    io::{Error, Result},
    sync::atomic::Ordering,
    time::Duration,
};
use support::{
    DATA, GSS, INTEGRITY, Reply, STOP, Signed, eventually, free_port, opaque, record, send, serial,
    start, words,
};

const BIND_CONN_TO_SESSION: u32 = 41;
const EXCHANGE_ID: u32 = 42;
const CREATE_SESSION: u32 = 43;
const SEQUENCE: u32 = 53;
const CB_SEQUENCE: u32 = 11;
const CB_RECALL_SLOT: u32 = 10;
const NO_SPACE: u32 = 28;
const CONN_BACK_CHAN: u32 = 2;
const CDFC4_BACK_OR_BOTH: u32 = 7;
const CB_PATH_DOWN: u32 = 1;
const CB_PROGRAM: u32 = 0x4000_0000;
const AUTH_NONE: u32 = 0;
const AUTH_SYS: u32 = 1;
const BACK: &[u8] = b"back-handle";

/// `bytes` as XDR opaque<>, in words.
fn packed(bytes: &[u8]) -> Result<Vec<u32>> {
    let mut out = Vec::new();
    opaque(&mut out, bytes)?;
    Ok(out
        .chunks_exact(4)
        .filter_map(|c| c.try_into().ok().map(u32::from_be_bytes))
        .collect())
}

/// A connection with its RPCSEC_GSS sequence numbers, which only rise.
struct Peer {
    client: Signed,
    seq: u32,
}

impl Peer {
    fn connect(port: u16) -> Result<Self> {
        // Connecting spends sequence number 2 on the NULL call.
        Ok(Self {
            client: eventually(port, Duration::from_secs(10))?,
            seq: 2,
        })
    }

    fn one(&mut self, op: u32, args: &[u32]) -> Result<(u32, Vec<u32>)> {
        self.seq += 1;
        self.client.compound_one(self.seq, op, args)
    }

    /// EXCHANGE_ID for `owner` with SP4_NONE: the client ID and sequence.
    fn exchange(&mut self, owner: &[u8]) -> Result<[u32; 3]> {
        let mut args = vec![0, 1];
        args.extend(packed(owner)?);
        args.extend([0, 0, 0]);
        let (status, result) = self.one(EXCHANGE_ID, &args)?;
        match (status, result.as_slice()) {
            (0, [hi, lo, sequence, ..]) => Ok([*hi, *lo, *sequence]),
            _ => Err(Error::other(format!("EXCHANGE_ID: {status} {result:?}"))),
        }
    }

    /// CREATE_SESSION with a fore channel of `slots` slots and the callback
    /// security parameters `parms` (`count` of them).
    fn create(
        &mut self,
        [hi, lo, sequence]: [u32; 3],
        flags: u32,
        slots: u32,
        count: u32,
        parms: &[u32],
    ) -> Result<(u32, Vec<u32>)> {
        let mut args = vec![hi, lo, sequence, flags];
        args.extend([0, 8192, 8192, 2128, 16, slots, 0]);
        args.extend([0, 4096, 4096, 0, 2, 1, 0]);
        args.extend([CB_PROGRAM, count]);
        args.extend(parms);
        self.one(CREATE_SESSION, &args)
    }

    /// A lone SEQUENCE on slot 0: the highest slot ID, the target and the
    /// status flags (RFC 8881 §18.46.3). The next record on the connection
    /// must be its reply, so a callback sent before it fails the call.
    fn sequence(&mut self, session: [u32; 4], id: u32) -> Result<(u32, u32, u32)> {
        let mut ops = vec![SEQUENCE];
        ops.extend(session);
        ops.extend([id, 0, 0, 0]);
        self.seq += 1;
        let (status, rest) = self.client.compound_ops(self.seq, 1, &ops)?;
        match (status, rest.get(9..12)) {
            (0, Some(&[highest, target, flags])) => Ok((highest, target, flags)),
            _ => Err(Error::other(format!("SEQUENCE: {status} {rest:?}"))),
        }
    }

    /// The next record, which must be a callback of `procedure` protected as
    /// RFC 2203 §5.3.1 and §5.3.3.4.2 say, under the back handle the client
    /// offered: its xid, GSS sequence number and arguments.
    fn callback(&mut self, procedure: u32) -> Result<(u32, u32, Vec<u8>)> {
        let bytes = record(&mut self.client.stream)?;
        let mut x = Reply(&bytes);
        let xid = x.word()?;
        let head = [x.word()?, x.word()?, x.word()?, x.word()?, x.word()?];
        assert_eq!(head, [0, 2, CB_PROGRAM, 1, procedure], "a callback CALL");
        assert_eq!(x.word()?, GSS, "an unprotected callback");
        let mut cred = Reply(x.opaque()?);
        let header = bytes
            .get(..bytes.len() - x.0.len())
            .ok_or_else(|| Error::other("short callback"))?;
        assert_eq!(x.word()?, GSS, "the verifier's flavor");
        self.client
            .ctx
            .verify_mic(header, x.opaque()?)
            .map_err(Error::other)?;
        let (version, gss_procedure, seq) = (cred.word()?, cred.word()?, cred.word()?);
        assert_eq!((version, gss_procedure), (1, DATA));
        assert_eq!(cred.word()?, INTEGRITY, "gcbp_service");
        assert_eq!(cred.opaque()?, BACK, "gcbp_handle_from_client");
        let data = x.opaque()?;
        let tag = x.opaque()?;
        assert!(x.0.is_empty(), "bytes after the checksum");
        self.client
            .ctx
            .verify_mic(data, tag)
            .map_err(Error::other)?;
        let mut data = Reply(data);
        assert_eq!(data.word()?, seq, "databody_integ.seq_num");
        Ok((xid, seq, data.0.to_vec()))
    }

    /// The protected reply to the callback `xid` (RFC 2203 §5.3.3.2).
    fn answer(&mut self, xid: u32, seq: u32, results: &[u32]) -> Result<()> {
        let verifier = self
            .client
            .ctx
            .get_mic(&seq.to_be_bytes())
            .map_err(Error::other)?;
        let mut data = Vec::new();
        words(&mut data, &[seq]);
        words(&mut data, results);
        let tag = self.client.ctx.get_mic(&data).map_err(Error::other)?;
        let mut out = Vec::new();
        words(&mut out, &[xid, 1, 0, GSS]);
        opaque(&mut out, &verifier)?;
        words(&mut out, &[0]);
        opaque(&mut out, &data)?;
        opaque(&mut out, &tag)?;
        send(&mut self.client.stream, &out)
    }

    /// The GSS alternative naming this connection's own context.
    fn gss_parm(&self) -> Result<Vec<u32>> {
        let mut parm = vec![GSS, INTEGRITY];
        parm.extend(packed(&self.client.handle)?);
        parm.extend(packed(BACK)?);
        Ok(parm)
    }
}

/// The session ID, csr_flags and fore slot count of a CREATE_SESSION result.
fn session(result: &(u32, Vec<u32>)) -> Result<([u32; 4], u32, u32)> {
    match (result.0, result.1.as_slice()) {
        (0, [a, b, c, d, _, flags, _, _, _, _, _, slots, ..]) => {
            Ok(([*a, *b, *c, *d], *flags, *slots))
        }
        _ => Err(Error::other(format!("CREATE_SESSION: {result:?}"))),
    }
}

fn under_listener(name: &str, work: impl FnOnce(u16) -> Result<()>) -> Result<()> {
    let _turn = serial();
    let port = free_port()?;
    let server = start(name, &[port])?;
    let result = work(port);
    STOP.store(true, Ordering::Release);
    server
        .join()
        .map_err(|_| Error::other("server thread panicked"))??;
    result
}

/// RFC 8881 §18.36.3: the server may use any offered flavor; on a krb5i export
/// it uses the RPCSEC_GSS one though AUTH_NONE and AUTH_SYS come first. CB_NULL
/// and the recall (CB_RECALL_SLOT, §20.8, sent when another client's
/// CREATE_SESSION finds no room) both arrive integrity protected, and the
/// client's protected reply is accepted: the slots come down.
#[test]
fn the_backchannel_of_a_krb5i_export_carries_a_protected_recall() -> Result<()> {
    under_listener("krb5-callback-recall", |port| {
        let mut victim = Peer::connect(port)?;
        let client = victim.exchange(b"callback-victim")?;
        let mut parms = vec![AUTH_NONE, AUTH_SYS, 7];
        parms.extend(packed(b"host")?);
        parms.extend([1000, 1000, 0]);
        parms.extend(victim.gss_parm()?);
        let created = victim.create(client, CONN_BACK_CHAN, 8, 3, &parms)?;
        let (id, flags, slots) = session(&created)?;
        assert_eq!((flags & CONN_BACK_CHAN, slots), (CONN_BACK_CHAN, 8));
        let (xid, probe, args) = victim.callback(0)?;
        assert!(args.is_empty(), "CB_NULL has no arguments");
        victim.answer(xid, probe, &[])?;
        let (_, _, status) = victim.sequence(id, 1)?;
        assert_eq!(
            status & CB_PATH_DOWN,
            0,
            "the signed reply confirms the path"
        );

        // Spend the export's replay space: the refusal asks for slots back.
        let mut other = Peer::connect(port)?;
        let [hi, lo, first] = other.exchange(b"callback-pressure")?;
        let mut refused = false;
        for n in 0..4096 {
            let (status, _) = other.create([hi, lo, first + n], 0, 32, 1, &[AUTH_NONE])?;
            if status == NO_SPACE {
                refused = true;
                break;
            }
            assert_eq!(status, 0, "CREATE_SESSION {n}");
        }
        assert!(refused, "the export never ran out of session space");

        let (xid, recall, args) = victim.callback(1)?;
        assert!(recall > probe, "the GSS sequence number rises");
        // Empty tag, minor version 1, ident 0, two operations: CB_SEQUENCE
        // (serial 1, slot 0, nothing referred) and CB_RECALL_SLOT to half.
        let mut want = vec![0, 1, 0, 2, CB_SEQUENCE];
        want.extend(id);
        want.extend([1, 0, 0, 0, 0, CB_RECALL_SLOT, 3]);
        let mut bytes = Vec::new();
        words(&mut bytes, &want);
        assert_eq!(args, bytes);
        let mut results = vec![0, 0, 2, CB_SEQUENCE, 0];
        results.extend(id);
        results.extend([1, 0, 0, 0, CB_RECALL_SLOT, 0]);
        victim.answer(xid, recall, &results)?;
        let (highest, target, status) = victim.sequence(id, 2)?;
        assert_eq!(
            (highest, target),
            (3, 3),
            "the accepted recall takes effect"
        );
        assert_eq!(status & CB_PATH_DOWN, 0);
        Ok(())
    })
}

/// RFC 8881 §2.10.8.2 and isolation D1: a krb5i export never uses an
/// unprotected callback channel. Offered only AUTH_NONE and AUTH_SYS it claims
/// no back channel and sends nothing, even on a connection bound for one. A
/// protected probe answered without RPCSEC_GSS leaves the path down.
#[test]
fn a_krb5i_export_refuses_an_unprotected_callback_channel() -> Result<()> {
    under_listener("krb5-callback-unprotected", |port| {
        let mut plain = Peer::connect(port)?;
        let client = plain.exchange(b"callback-plain")?;
        let mut parms = vec![AUTH_NONE, AUTH_SYS, 7];
        parms.extend(packed(b"host")?);
        parms.extend([1000, 1000, 0]);
        let created = plain.create(client, CONN_BACK_CHAN, 8, 2, &parms)?;
        let (id, flags, _) = session(&created)?;
        assert_eq!(flags & CONN_BACK_CHAN, 0, "no back channel is claimed");
        let (_, _, status) = plain.sequence(id, 1)?;
        assert_eq!(status & CB_PATH_DOWN, CB_PATH_DOWN);
        // A second connection binds both directions: it must get no probe.
        let mut back = Peer::connect(port)?;
        let mut bind = id.to_vec();
        bind.extend([CDFC4_BACK_OR_BOTH, 0]);
        let (bound, _) = back.one(BIND_CONN_TO_SESSION, &bind)?;
        assert_eq!(bound, 0, "BIND_CONN_TO_SESSION");
        let (_, _, status) = back.sequence(id, 2)?;
        assert_eq!(status & CB_PATH_DOWN, CB_PATH_DOWN);

        let mut forger = Peer::connect(port)?;
        let client = forger.exchange(b"callback-unsigned-reply")?;
        let parm = forger.gss_parm()?;
        let created = forger.create(client, CONN_BACK_CHAN, 8, 1, &parm)?;
        let (id, ..) = session(&created)?;
        let (xid, _, _) = forger.callback(0)?;
        let mut reply = Vec::new();
        // Accepted, AUTH_NONE verifier, SUCCESS.
        words(&mut reply, &[xid, 1, 0, AUTH_NONE, 0, 0]);
        send(&mut forger.client.stream, &reply)?;
        let (_, _, status) = forger.sequence(id, 1)?;
        assert_eq!(status & CB_PATH_DOWN, CB_PATH_DOWN);
        Ok(())
    })
}
