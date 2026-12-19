// Rows and columns each use the high two bits for access, low two for deny.
// Generated data only. Tests in both crates consume the same RFC oracle.
const STATUS: [[u32; 16]; 16] = include!("share-status.in");

pub(crate) fn status(access: u32, deny: u32, request: u32, block: u32) -> u32 {
    assert!(access <= 3 && deny <= 3 && request <= 3 && block <= 3);
    STATUS
        .get((access * 4 + deny) as usize)
        .and_then(|row| row.get((request * 4 + block) as usize))
        .copied()
        .unwrap_or(u32::MAX)
}
