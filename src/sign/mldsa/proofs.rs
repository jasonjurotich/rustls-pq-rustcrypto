//! Kani proofs for reading an ML-DSA private key file (RFC 9881 §6). Dev tool
//! only. Run: `cargo kani` in the repo root.
//!
//! Contract of `parts`, proven for every input of up to 12 bytes (the DER
//! reader; 36 bytes did not finish in 15 minutes on 2026-12-30). The 34-byte
//! seed-only form is proven by `seed_only_form_is_read` for every seed:
//! - it never panics, whatever the file holds;
//! - under 34 bytes it never answers "seed only";
//! - the seed-only form `80 20 <32 bytes>` is always accepted as that seed.

use super::parts;

#[kani::proof]
#[kani::unwind(14)]
fn parts_never_panics() {
    let key: [u8; 12] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 12);
    let key = &key[..len];
    // Under 34 bytes the seed-only answer is impossible; anything else is fine
    // as long as nothing panics.
    assert!(!matches!(parts(key), Ok((_, None))), "a seed-only answer needs 34 bytes");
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
