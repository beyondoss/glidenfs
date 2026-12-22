//! Records in and out of an in-memory transport.
use super::*;
struct Writer<'a>(&'a AtomicBool, Vec<u8>);
impl Write for Writer<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.store(true, Ordering::Release);
        let prefix = data.get(..3).unwrap_or(data);
        self.1.extend_from_slice(prefix);
        Ok(prefix.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn stop_during_reply_finishes_one_record_and_excludes_the_pipeline() -> io::Result<()> {
    let export = crate::testing::export(crate::volume::Volume::new(std::path::Path::new("."))?)
        .map_err(|status| io::Error::other(format!("{status:?}")))?;
    let mut requests = Output::default();
    for xid in [2, 3] {
        requests.words(&[LAST | 40, xid, 0, 2, 100003, 4, 0, 0, 0, 0, 0]);
    }
    let stop = AtomicBool::new(false);
    let mut writer = Writer(&stop, Vec::new());
    connection(requests.0.as_slice(), &mut writer, &export, &stop)?;
    let mut expected = Output::default();
    expected.words(&[LAST | 24, 2, 1, 0, 0, 0, 0]);
    assert_eq!(writer.1, expected.0);
    Ok(())
}

#[test]
fn record_limits_precede_allocation() {
    let mut record = Arc::<Buffers>::default().take();
    let mut read = |input: &[u8]| read_record(&mut &*input, &mut record, MAX_RECORD, |_| Ok(()));
    assert!(read(&[0xff; 4]).is_err());
    assert!(read(&[0; 1024]).is_err());
    assert_eq!(record.0.capacity(), crate::limits::BUFFER);
}

// Unit: ARCHITECTURE "What one tenant can make the server hold": a large
// record that trickles in ends at its deadline, which a test cannot wait for.
#[test]
fn a_large_record_past_its_deadline_is_abandoned() {
    struct Trickle;
    impl io::Read for Trickle {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            Ok(1.min(buf.len()))
        }
    }
    let past = Instant::now();
    let got = read_body(&mut Trickle, &mut [0; 8], Some(past));
    assert_eq!(got.map_err(|e| e.kind()), Err(io::ErrorKind::TimedOut));
}

fn call(records: &[u32]) -> io::Result<Vec<u8>> {
    let export = crate::testing::export(crate::volume::Volume::new(std::path::Path::new("."))?)
        .map_err(|status| io::Error::other(format!("{status:?}")))?;
    let mut input = Output::default();
    input.words(records);
    let mut sent = Vec::new();
    // The input ends after the last record: the only legal failure.
    let end = connection(
        input.0.as_slice(),
        &mut sent,
        &export,
        &AtomicBool::new(false),
    );
    assert_eq!(end.map_err(|e| e.kind()), Err(io::ErrorKind::UnexpectedEof));
    Ok(sent)
}

// RFC 8881 §16.1: NULL has a void argument and a void result, and the
// server should do no unnecessary work: the reply is the bare accepted
// header (RC01, RC02). Trailing argument bytes are not void.
// Kept: already RPC-record in, record out through `connection`; no COMPOUND is involved.
#[test]
fn null_takes_and_returns_nothing() -> io::Result<()> {
    let mut expected = Output::default();
    expected.words(&[LAST | 24, 2, 1, 0, 0, 0, 0]);
    // AUTH_NONE, then AUTH_SYS with a minimal credential.
    assert_eq!(
        call(&[LAST | 40, 2, 0, 2, 100003, 4, 0, 0, 0, 0, 0])?,
        expected.0
    );
    let sys = [LAST | 60, 2, 0, 2, 100003, 4, 0, 1, 20, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(call(&sys)?, expected.0);
    // One word of arguments: GARBAGE_ARGS (RPC accept_stat 4).
    let reply = call(&[LAST | 44, 2, 0, 2, 100003, 4, 0, 0, 0, 0, 0, 7])?;
    let mut garbage = Output::default();
    garbage.words(&[LAST | 24, 2, 1, 0, 0, 0, 4]);
    assert_eq!(reply, garbage.0);
    Ok(())
}

mod timing;
