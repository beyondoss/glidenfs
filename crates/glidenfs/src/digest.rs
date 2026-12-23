//! The keyed digest of a request's tail, which tells a retry from a different
//! request that reuses its sequence ID. What it has to resist, and its bound:
//! ARCHITECTURE.md, "Requests and replay".

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};

/// The digest one export uses, under a key drawn when it started.
pub(crate) enum Digest {
    /// GMAC, whose tag under one fixed nonce is the universal hash GHASH.
    Gmac(LessSafeKey),
    /// Keyed BLAKE3, for a CPU without carry-less multiplication, where GHASH
    /// is many times slower than BLAKE3.
    Blake3([u8; 32]),
}

impl Digest {
    pub(crate) fn new(key: [u8; 32]) -> Self {
        match UnboundKey::new(&AES_256_GCM, &key) {
            Ok(gmac) if carryless_multiply() => Self::Gmac(LessSafeKey::new(gmac)),
            _ => Self::Blake3(key),
        }
    }

    /// `None` if the library refuses, which it does only above 2^36 bytes.
    pub(crate) fn of(&self, bytes: &[u8]) -> Option<u128> {
        match self {
            Self::Gmac(key) => {
                // A nonce must not repeat where a tag is shown to anyone. These
                // tags never leave the process, and one fixed nonce is what
                // makes equal bytes give equal tags.
                let nonce = Nonce::assume_unique_for_key([0; 12]);
                let tag = key
                    .seal_in_place_separate_tag(nonce, Aad::from(bytes), &mut [])
                    .ok()?;
                tag.as_ref().try_into().ok().map(u128::from_be_bytes)
            }
            Self::Blake3(key) => blake3::keyed_hash(key, bytes)
                .as_bytes()
                .first_chunk()
                .map(|half| u128::from_be_bytes(*half)),
        }
    }
}

fn carryless_multiply() -> bool {
    #[cfg(target_arch = "x86_64")]
    return std::arch::is_x86_feature_detected!("pclmulqdq");
    #[cfg(target_arch = "aarch64")]
    return std::arch::is_aarch64_feature_detected!("pmull");
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    return false;
}
