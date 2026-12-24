//! Local A/B comparison on the production record reader.
use super::super::{read_record, stream::Deadlined};
use std::io::{self, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Instant;
const WARMUP: usize = 1000;
const N: usize = 10000;
struct Counted<'a> {
    calls: usize,
    stream: &'a TcpStream,
}
impl Read for Counted<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        self.stream.read(buf)
    }
}
impl Deadlined for BufReader<&mut Counted<'_>> {
    fn read_by(&mut self, _: Option<Instant>) {}
}
fn trial(buffered: bool, n: usize) -> io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let mut peer = TcpStream::connect(listener.local_addr()?)?;
    peer.set_nodelay(true)?;
    let (sock, _) = listener.accept()?;
    sock.set_nodelay(true)?;
    let reader = thread::spawn(move || -> io::Result<usize> {
        let mut socket = &sock;
        let mut reader = Counted {
            calls: 0,
            stream: &sock,
        };
        let mut input = BufReader::with_capacity(if buffered { 8192 } else { 0 }, &mut reader);
        let mut data = std::sync::Arc::<crate::buffers::Buffers>::default().take();
        for _ in 0..N + WARMUP {
            read_record(&mut input, &mut data, crate::limits::MAX_RECORD, |_| Ok(()))?;
            assert_eq!(data.0.len(), n);
            socket.write_all(
                data.0
                    .first_chunk::<4>()
                    .ok_or(io::ErrorKind::InvalidData)?,
            )?;
        }
        Ok(reader.calls)
    });
    let mut payload = vec![0; n + 4];
    payload
        .first_chunk_mut::<4>()
        .ok_or(io::ErrorKind::InvalidInput)?
        .copy_from_slice(
            &(super::super::LAST | u32::try_from(n).map_err(io::Error::other)?).to_be_bytes(),
        );
    let mut samples = Vec::with_capacity(N);
    for i in 0..WARMUP + N {
        let sequence = u32::try_from(i).map_err(io::Error::other)?.to_be_bytes();
        payload
            .get_mut(4..8)
            .ok_or(io::ErrorKind::InvalidInput)?
            .copy_from_slice(&sequence);
        let mut result = [0; 4];
        let t = Instant::now();
        peer.write_all(&payload)?;
        peer.read_exact(&mut result)?;
        let elapsed = t.elapsed().as_nanos();
        assert_eq!(result, sequence);
        if i >= WARMUP {
            samples.push(elapsed);
        }
    }
    let reads = crate::report::joined("reader", reader.join())??;
    let total = samples.iter().sum::<u128>();
    samples.sort_unstable();
    let q = |percent| {
        samples
            .get(N * percent / 100 - 1)
            .copied()
            .ok_or(io::ErrorKind::InvalidData)
    };
    println!(
        "record {n} {buffered} {reads} {} {} {}",
        q(50usize)?,
        q(99usize)?,
        10_000_000_000_000u128 / total
    );
    Ok(())
}
#[test]
#[ignore = "release loopback timing experiment"]
fn record_reads() -> io::Result<()> {
    for i in 0..6 {
        for n in [128, 4224, 65664] {
            for buffered in [i % 2 == 0, i % 2 != 0] {
                trial(buffered, n)?;
            }
        }
    }
    Ok(())
}
