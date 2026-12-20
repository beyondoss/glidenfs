//! Cost of EXCHANGE_ID against the client table (RFC 8881 §18.35). Each new
//! owner scans every client three ways: `by_owner` twice and the unconfirmed
//! count, plus an oldest-first eviction scan once 1024 are unconfirmed. This
//! measures them; run with
//! `cargo test --release -p glidenfs --lib exchange_cost -- --ignored --nocapture`.
use super::*;
use crate::status::SERVERFAULT;
use std::time::Instant;

const SAMPLES: usize = 60;

fn client(owner: &[u8], confirmed: bool) -> Client {
    Client {
        principal: Principal::Gss(b"alice@GLIDENFS.TEST".to_vec()),
        last_renewal: Arc::new(Mutex::new(Instant::now())),
        owner: owner.to_vec(),
        verifier: 1,
        confirmed,
        serial: 0,
        last: Err(MISORDERED),
        paths: Arc::default(),
    }
}

/// p50 and p95 in microseconds of one new-owner EXCHANGE_ID on a table of
/// `table` clients, `unconfirmed` of them unconfirmed.
fn measure(table: usize, unconfirmed: usize) -> Result<(f64, f64)> {
    let mut reg = Registry::default();
    for i in 0..table {
        let owner = format!("owner-{i}");
        reg.clients.insert(
            ClientId(i as u64 + 1),
            client(owner.as_bytes(), i >= unconfirmed),
        );
    }
    let who = Principal::Gss(b"alice@GLIDENFS.TEST".to_vec());
    let mut micros = Vec::with_capacity(SAMPLES);
    for i in 0..SAMPLES {
        let before: std::collections::HashSet<_> = reg.clients.keys().copied().collect();
        let owner = format!("fresh-{i}");
        let start = Instant::now();
        reg.exchange(owner.as_bytes(), 1, false, &who, None)?;
        micros.push(start.elapsed().as_secs_f64() * 1e6);
        // Hold the table size: drop what this call added, restore what it evicted.
        reg.clients.retain(|id, _| before.contains(id));
        for (i, id) in before.iter().enumerate() {
            reg.clients
                .entry(*id)
                .or_insert_with(|| client(format!("restored-{i}").as_bytes(), true));
        }
    }
    micros.sort_by(f64::total_cmp);
    let at = |i: usize| micros.get(i).copied().ok_or(SERVERFAULT);
    Ok((at(SAMPLES / 2)?, at(SAMPLES * 95 / 100)?))
}

#[test]
#[ignore = "a measurement, run in release on E2B"]
fn exchange_cost() -> Result<()> {
    for (table, unconfirmed) in [(1_000, 1_000), (1_024, 1_024), (10_000, 1_024), (10_000, 0)] {
        let (p50, p95) = measure(table, unconfirmed)?;
        eprintln!(
            "exchange_cost table={table} unconfirmed={unconfirmed} p50={p50:.1}us p95={p95:.1}us n={SAMPLES}"
        );
    }
    Ok(())
}
