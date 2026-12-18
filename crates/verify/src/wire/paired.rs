//! Alternating closed-loop mixed work on a single NFS session per guest.
use super::*;
use std::time::Instant;

struct Client<'a> {
    trace: Trace<'a>,
    dir: Vec<u8>,
    file: Open,
}
impl<'a> Client<'a> {
    fn new(stream: &'a mut TcpStream, capture: &'a mut dyn Write, nonce: u64) -> Result<Self> {
        let mut trace = Trace::new(Channel::Live { stream, capture }, nonce, "pair".into());
        let (id, owner, dir) = trace.setup()?;
        let file = trace.open(&dir, id, &owner, "data", false, None)?;
        Ok(Self { trace, dir, file })
    }
    fn cycle(&mut self, i: u32) -> Result<[u128; 6]> {
        let mut last = Instant::now();
        let mut step = || {
            let now = Instant::now();
            let elapsed = now.duration_since(last).as_nanos();
            last = now;
            elapsed
        };
        let trace = &mut self.trace;
        let off = (i as usize * 83 % 256) * BLOCK;
        trace.lookup(&self.dir, None)?;
        let hit = step();
        trace.lookup(&self.dir, Some(i))?;
        let miss = step();
        trace.read(&self.file, off, BLOCK, None)?;
        let small = step();
        let bytes = trace.write(&self.file, i, off, 1)?;
        trace.update(off, &bytes)?;
        let write = step();
        trace.commit(&self.file)?;
        let commit = step();
        trace.read(&self.file, off & !65535, 65536, None)?;
        Ok([hit, miss, small, write, commit, step()])
    }
    fn trial(&mut self, round: u32, name: &str, log: &mut dyn Write) -> Result<()> {
        const N: u32 = 128;
        let mut times = [0u128; 6];
        let mut timings = Vec::with_capacity(N as usize);
        let start = Instant::now();
        for i in 0..N {
            let t = Instant::now();
            for (total, dt) in times.iter_mut().zip(self.cycle(round * N + i)?) {
                *total += dt;
            }
            timings.push(t.elapsed().as_nanos());
        }
        let elapsed = start.elapsed().as_nanos().max(1);
        timings.sort_unstable();
        let q = |p: usize| {
            timings
                .get((timings.len() * p).div_ceil(100) - 1)
                .ok_or("missing sample")
        };
        let rate = u128::from(N) * 1_000_000_000 / elapsed;
        let [hit, miss, small, write, commit, large] = times.map(|ns| ns / u128::from(N));
        writeln!(
            log,
            "{round} {name} {rate} {} {} {hit} {miss} {small} {write} {commit} {large}",
            q(50)?,
            q(99)?
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }
}
pub(crate) fn measurement(
    streams: [&mut TcpStream; 2],
    nonce: u64,
    log: &mut dyn Write,
) -> Result<Vec<u8>> {
    let [linux, candidate] = streams;
    let (mut a, mut b) = (std::io::sink(), std::io::sink());
    let mut linux = Client::new(linux, &mut a, nonce)?;
    let mut candidate = Client::new(candidate, &mut b, !nonce)?;
    writeln!(log, "round server cycles_per_second p50_ns p99_ns avg_hit_ns avg_miss_ns avg_read4k_ns avg_write_ns avg_commit_ns avg_read64k_ns").map_err(|e| e.to_string())?;
    // Round zero warms both connections and files. Reverse order every round.
    for round in 0..=6 {
        if round % 2 == 0 {
            linux.trial(round, "linux", log)?;
            candidate.trial(round, "candidate", log)?;
        } else {
            candidate.trial(round, "candidate", log)?;
            linux.trial(round, "linux", log)?;
        }
    }
    linux.trace.close(&linux.file, false)?;
    candidate.trace.close(&candidate.file, false)?;
    let a = linux.trace.report;
    let b = candidate.trace.report;
    ensure(
        a.events == b.events && a.differences == b.differences && a.data == b.data,
        "reject timings: profiles diverged",
    )?;
    Ok(a.data)
}
