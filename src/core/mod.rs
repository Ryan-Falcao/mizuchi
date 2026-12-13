pub const FNV1A_OFFSET_BASIS: u64 = 14_695_981_039_346_656_037;
pub const FNV1A_PRIME: u64 = 1_099_511_628_211;

#[inline]
pub fn fnv1a_update(mut hash: u64, data: &[u8]) -> u64 {
    for &b in data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

#[inline]
pub fn fnv1a_hash(data: &[u8]) -> u64 {
    fnv1a_update(FNV1A_OFFSET_BASIS, data)
}

/// ASCII case-insensitive substring search (matching C `sv_contains_icase`).
pub fn contains_icase(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len())
        .any(|w| w.eq_ignore_ascii_case(n))
}
