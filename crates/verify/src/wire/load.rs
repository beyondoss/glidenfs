//! Open-loop cycles on independent TCP connections with one slot each.
//! The clock keeps running while a session is busy. Measured latency includes
//! waiting behind earlier requests, including any backlog after the window.
use super::*;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

mod metrics;
mod plan;
pub(crate) use plan::validate_load;
use plan::{EXTENT, Plan};

#[derive(Debug, Clone, Copy)]
pub(crate) enum Auth {
    Sys,
    #[cfg(feature = "krb5i")]
    Krb5i,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Traffic {
    pub volumes: usize,
    pub rate: u32,
    pub cycles: u32,
    pub hot: u32,
    pub auth: Auth,
}

struct Ready {
    client: u64,
    session: Id,
    limits: Limits,
    start: mpsc::Sender<Instant>,
}

struct Sample {
    sent: Duration,
    finished: Duration,
    committed: Result<u32>,
}

#[derive(Default)]
struct Outcome {
    samples: Vec<Sample>,
    stages: [metrics::Stage; 6],
    data: Vec<u8>,
    failure: Option<String>,
}

// Each byte depends on the global session number, generation and position.
// Session numbers uniquely determine the volume and its private extent.
fn page(index: usize, generation: u32) -> [u8; BLOCK] {
    let mut block = [0u8; BLOCK];
    let mut word = (index as u64) << 32 | u64::from(generation);
    for chunk in block.chunks_exact_mut(8) {
        word = word
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    block
}

fn cycle(
    trace: &mut Trace<'_>,
    dir: &[u8],
    file: &Open,
    p: Plan,
    generation: u32,
    stages: &mut [metrics::Stage; 6],
) -> Result<u32> {
    let offset = p.base + ((generation as usize * 11) % (EXTENT / BLOCK)) * BLOCK;
    let [hit, miss, small, write, commit, large] = stages;
    hit.measure(|| trace.lookup(dir, None))?;
    miss.measure(|| trace.lookup(dir, Some(generation)))?;
    small.measure(|| trace.read(file, offset, BLOCK, None))?;
    let committed = write.measure(|| {
        let bytes = page(p.index, generation);
        let level = trace.write_payload(file, offset, 1, &bytes)?;
        trace.update(offset, &bytes)?;
        Ok(level)
    })?;
    commit.measure(|| trace.commit(file))?;
    large.measure(|| trace.read(file, p.base, EXTENT, None))?;
    Ok(committed)
}

fn worker(
    mut stream: TcpStream,
    p: Plan,
    nonce: u64,
    auth: Auth,
    ready: mpsc::Sender<(Plan, Ready)>,
) -> Result<Outcome> {
    let mut sink = std::io::sink();
    let channel = match auth {
        Auth::Sys => Channel::Live {
            stream: &mut stream,
            capture: &mut sink,
        },
        #[cfg(feature = "krb5i")]
        Auth::Krb5i => Channel::Signed(Box::new(integrity::Client::connect(&mut stream)?)),
    };
    let mut trace = Trace::new(
        channel,
        nonce.wrapping_add(p.index as u64),
        format!("ld{:03}", p.index),
    );
    trace.measuring = true;
    let (client, owner, dir) = trace.setup()?;
    let limits = trace.limits;
    ensure(
        limits.slots == 1
            && limits.ops <= 16
            && limits.request <= 1 << 20
            && limits.response <= 1 << 20
            && limits.cached <= 4096,
        "server exceeded offered forechannel limits",
    )?;
    let file = trace.open(&dir, client, &owner, "data", false, None)?;
    // Validate the zero seed before a full warmup cycle, including a unique
    // write and readback. No measured call begins until all sessions are ready.
    trace.read(&file, p.base, EXTENT, None)?;
    cycle(&mut trace, &dir, &file, p, 0, &mut Default::default())?;
    let mut outcome = Outcome {
        samples: Vec::with_capacity(p.cycles as usize),
        ..Outcome::default()
    };
    let (start, gate) = mpsc::channel();
    ready
        .send((
            p,
            Ready {
                client,
                session: trace.session,
                limits,
                start,
            },
        ))
        .map_err(|_| "setup cancelled")?;
    drop(ready);
    let epoch = gate.recv().map_err(|_| "another session failed setup")?;
    let deadline = epoch + p.window() + Duration::from_secs(10);
    for i in 0..p.cycles {
        let due = epoch + p.due(i);
        if let Some(delay) = due.checked_duration_since(Instant::now()) {
            thread::sleep(delay);
        }
        if Instant::now() >= deadline {
            outcome.failure = Some("drain deadline exceeded".into());
            return Ok(outcome);
        }
        let sent = epoch.elapsed();
        let committed = cycle(&mut trace, &dir, &file, p, i + 1, &mut outcome.stages);
        let finished = epoch.elapsed();
        outcome.failure = committed.as_ref().err().cloned();
        outcome.samples.push(Sample {
            sent,
            finished,
            committed,
        });
        if outcome.failure.is_some() {
            return Ok(outcome);
        }
        if Instant::now() > deadline {
            outcome.failure = Some("drain deadline exceeded".into());
            return Ok(outcome);
        }
    }
    outcome.failure = trace
        .close(&file, false)
        .and_then(|()| trace.destroy(client))
        .and_then(|()| trace.channel.finish())
        .err();
    outcome.data = trace
        .report
        .data
        .get(p.base..p.base + EXTENT)
        .ok_or("invalid extent")?
        .to_vec();
    Ok(outcome)
}

pub(crate) fn load(
    streams: Vec<TcpStream>,
    nonce: u64,
    traffic: Traffic,
    log: &mut dyn Write,
) -> Result<Vec<Vec<u8>>> {
    let Traffic {
        volumes,
        rate,
        cycles,
        hot,
        auth,
    } = traffic;
    let sessions = streams.len();
    validate_load(sessions, volumes, rate, cycles, hot)?;
    let setup = Instant::now();
    let (ready, inbox) = mpsc::channel();
    let mut jobs = Vec::with_capacity(sessions);
    for (i, stream) in streams.into_iter().enumerate() {
        let plan = Plan::new(i, sessions, volumes, rate, cycles, hot);
        let tx = ready.clone();
        let job = thread::Builder::new()
            .name(format!("session-{i}"))
            .spawn(move || worker(stream, plan, nonce, auth, tx));
        jobs.push((plan, job));
    }
    drop(ready);
    // Every worker releases its sender before waiting. A failed setup or
    // thread spawn therefore cancels the whole run instead of wedging a barrier.
    let mut connected: Vec<_> = inbox.into_iter().collect();
    connected.sort_by_key(|(p, _)| p.index);
    let mut clients = HashSet::new();
    let mut ids = HashSet::new();
    let mut started = connected.len() == sessions
        && connected.iter().all(|(p, c)| {
            clients.insert((p.volume, c.client)) && ids.insert((p.volume, c.session))
        });
    let setup_time = setup.elapsed();
    if started {
        let epoch = Instant::now() + Duration::from_millis(100);
        for (_, c) in &connected {
            started &= c.start.send(epoch).is_ok();
        }
    } else {
        connected.clear();
    }
    let mut outcomes = Vec::with_capacity(sessions);
    for (p, job) in jobs {
        let result = job
            .map_err(|e| e.to_string())
            .and_then(|job| job.join().map_err(|_| "load worker panicked")?);
        outcomes.push((
            p,
            result.unwrap_or_else(|e| Outcome {
                failure: Some(e),
                ..Outcome::default()
            }),
        ));
    }
    writeln!(log, "session_setup_ns={}", setup_time.as_nanos()).map_err(|e| e.to_string())?;
    metrics::report(log, &connected, &outcomes, volumes, rate, hot, started)
        .map_err(|e| e.to_string())?;
    ensure(
        started
            && outcomes
                .iter()
                .all(|(p, o)| o.failure.is_none() && o.samples.len() == p.cycles as usize),
        "load failed: inspect session failures, identities and unissued cycles in measurements",
    )?;
    let mut images = vec![vec![0; FILE]; volumes];
    for (p, outcome) in outcomes {
        let part = images
            .get_mut(p.volume)
            .and_then(|image| image.get_mut(p.base..p.base + EXTENT))
            .ok_or("invalid final model extent")?;
        ensure(outcome.data.len() == part.len(), "incomplete client model")?;
        part.copy_from_slice(&outcome.data);
    }
    Ok(images)
}

// The recovery profile fixes the schedule. Check every page independently
// of the offset calculation and image assembly in the load driver.
fn check_load_image(image: &[u8]) -> Result<()> {
    ensure(image.len() == FILE, "incomplete shared-file model")?;
    let offsets = [0, 11, 6, 1, 12, 7, 2, 13, 8];
    for (owner, extent) in image.chunks_exact(EXTENT).enumerate() {
        for (i, block) in extent.chunks_exact(BLOCK).enumerate() {
            let expected = match offsets.iter().position(|p| *p == i) {
                Some(n) => page(owner, u32::try_from(n).map_err(|_| "invalid page number")?),
                None => [0; BLOCK],
            };
            ensure(
                block == expected,
                "shared-file page differs from fixed schedule",
            )?;
        }
    }
    Ok(())
}

pub(crate) fn shared_image(
    streams: Vec<TcpStream>,
    nonce: u64,
    traffic: Traffic,
    log: &mut dyn Write,
) -> Result<Vec<u8>> {
    let sessions = streams.len();
    let Traffic { auth, cycles, .. } = traffic;
    match auth {
        Auth::Sys => ensure(
            sessions == 16 && cycles == 8,
            "unexpected shared image schedule",
        )?,
        #[cfg(feature = "krb5i")]
        Auth::Krb5i => ensure(matches!(sessions, 1 | 16), "unexpected signed owner count")?,
    }
    let [image]: [Vec<u8>; 1] = load(streams, nonce, traffic, log)?
        .try_into()
        .map_err(|_| "expected one shared volume")?;
    match auth {
        Auth::Sys => check_load_image(&image)?,
        #[cfg(feature = "krb5i")]
        Auth::Krb5i => check_signed_image(&image, sessions, cycles)?,
    }
    Ok(image)
}

#[cfg(feature = "krb5i")]
fn check_signed_image(image: &[u8], sessions: usize, cycles: u32) -> Result<()> {
    ensure(
        image.len() == FILE && cycles >= 16,
        "incomplete signed image",
    )?;
    for (owner, extent) in image.chunks_exact(EXTENT).enumerate() {
        if owner >= sessions {
            ensure(extent.iter().all(|b| *b == 0), "unused extent was changed")?;
            continue;
        }
        for (index, block) in extent.chunks_exact(BLOCK).enumerate() {
            // 3 is the inverse of the 11-page stride modulo 16.
            let generation = cycles - (cycles + 16 - (size(index)? * 3 % 16)) % 16;
            ensure(block == page(owner, generation), "wrong final signed page")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "krb5i")]
    #[test]
    fn signed_image_checks_all_pages_and_unused_extents() -> Result<()> {
        for (owners, cycles) in [(1, 120), (1, 960), (16, 60)] {
            let mut image = vec![0; FILE];
            for (index, extent) in image.chunks_exact_mut(EXTENT).take(owners).enumerate() {
                for generation in 0..=cycles {
                    let offset = (generation * 11 % 16) * BLOCK;
                    extent
                        .get_mut(offset..offset + BLOCK)
                        .ok_or("invalid test offset")?
                        .copy_from_slice(&page(index, size(generation)?));
                }
            }
            check_signed_image(&image, owners, size(cycles)?)?;
            for offset in [0, BLOCK * 11, FILE - 1] {
                let mut wrong = image.clone();
                *wrong.get_mut(offset).ok_or("bad page")? ^= 1;
                assert!(check_signed_image(&wrong, owners, size(cycles)?).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn page_identity_covers_session_and_generation() {
        let p = page(0, 1);
        assert_ne!(p, page(1, 1));
        assert_ne!(p, page(0, 2));
        assert_ne!(p, page(255, 1));
    }
}

#[cfg(test)]
#[test]
fn after_load_model_catches_lost_swapped_and_extra_pages() -> Result<()> {
    let mut data = vec![0u8; FILE];
    for (i, extent) in data.chunks_exact_mut(EXTENT).enumerate() {
        for n in 0..=8 {
            let off = n * 11 % 16 * BLOCK;
            extent
                .get_mut(off..off + BLOCK)
                .ok_or("bad test extent")?
                .copy_from_slice(&page(i, u32::try_from(n).map_err(|_| "generation")?));
        }
    }
    check_load_image(&data)?;
    let mut wrong = data.clone();
    wrong.get_mut(..BLOCK).ok_or("missing page")?.fill(0);
    assert!(check_load_image(&wrong).is_err());
    wrong
        .get_mut(..BLOCK)
        .ok_or("missing page")?
        .copy_from_slice(&page(1, 0));
    assert!(check_load_image(&wrong).is_err());
    data.get_mut(3 * BLOCK..4 * BLOCK)
        .ok_or("missing zero page")?
        .fill(1);
    assert!(check_load_image(&data).is_err());
    Ok(())
}
