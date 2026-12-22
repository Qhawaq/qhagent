use std::time::Duration;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS RNG unavailable");
    b
}

pub fn random_hex(n_bytes: usize) -> String {
    let mut b = vec![0u8; n_bytes];
    getrandom::fill(&mut b).expect("OS RNG unavailable");
    hex::encode(b)
}

/// Uniform random duration in [0, max].
pub fn jitter(max: Duration) -> Duration {
    if max.is_zero() {
        return Duration::ZERO;
    }
    let r = u64::from_le_bytes(random_bytes::<8>());
    Duration::from_millis(r % (max.as_millis() as u64 + 1))
}
