//! The settings every property binary uses (`wirefx` shares this file).

/// Cases per property when `HEGEL_TEST_CASES` is not set.
const CASES: u64 = 200;
/// Cases for a property whose every case starts a client, runs the export out
/// of replay space or waits for a peer, so that the default run stays fast.
const SLOW_CASES: u64 = 40;
/// The seed every property starts from unless `HEGEL_SEED` names another
/// (decimal, or hex with a `0x` prefix): a deep run uses several.
const SEED: u64 = 0x91de_c0de;

/// The seed of this run.
fn seed() -> u64 {
    std::env::var("HEGEL_SEED")
        .ok()
        .and_then(|s| {
            let s = s.trim();
            s.strip_prefix("0x")
                .map_or_else(|| s.parse().ok(), |h| u64::from_str_radix(h, 16).ok())
        })
        .unwrap_or(SEED)
}

/// The settings every property uses: a seed, a bounded budget and no example
/// database. The budget follows `HEGEL_TEST_CASES` when it is set. A deep run
/// is `HEGEL_TEST_CASES=50000 HEGEL_SEED=<n> mise run test:props`.
pub(crate) fn settings() -> hegel::Settings {
    settings_for(CASES)
}

/// [`settings`] for a property that costs far more per case than the rest.
pub(crate) fn slow_settings() -> hegel::Settings {
    settings_for(SLOW_CASES)
}

fn settings_for(default_cases: u64) -> hegel::Settings {
    let settings = hegel::Settings::new()
        .seed(Some(seed()))
        .database(None)
        .suppress_health_check([hegel::HealthCheck::TooSlow]);
    if std::env::var_os("HEGEL_TEST_CASES").is_some_and(|v| !v.is_empty()) {
        settings
    } else {
        settings.test_cases(default_cases)
    }
}
