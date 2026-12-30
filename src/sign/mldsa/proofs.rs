//! Kani proofs for reading an ML-DSA private key file (RFC 9881 §6). Dev tool
//! only. Run: `cargo kani` in the repo root.
//!
//! Contract of `parts`, proven for every input of up to 36 bytes (every
//! seed-only key is 34 bytes; longer files go through the same DER reader):
//! - it never panics, whatever the file holds;
//! - a returned seed is exactly 32 bytes and lies inside the input;
//! - the seed-only form `80 20 <32 bytes>` is always accepted as that seed.

use super::parts;

#[kani::proof]
#[kani::unwind(40)]
fn parts_never_panics() {
    let key: [u8; 36] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 36);
    let key = &key[..len];
    if let Ok((seed, None)) = parts(key) {
        assert!(seed.len() == 32);
        assert!(len == 34 && seed == &key[2..]);
    }
}

#[kani::proof]
#[kani::unwind(40)]
fn seed_only_form_is_read() {
    let seed: [u8; 32] = kani::any();
    let mut key = [0u8; 34];
    key[0] = 0x80;
    key[1] = 0x20;
    key[2..].copy_from_slice(&seed);
    let (got, expanded) = parts(&key).unwrap();
    assert!(got == &seed[..] && expanded.is_none());
}
