//! Kani proofs for the hybrid key share glue (dev tool only; nothing here is
//! compiled into the crate). Run: `cargo kani` in the repo root.
//!
//! The proofs call `split_exact`, the logic of `split_share` without rustls'
//! `Error`: dropping an `Error` (it can hold a Vec) is a loop with no bound,
//! and the first run (2026-12-30) spun on it for 10 minutes without an answer.
//! `split_share` is one line on top: `split_exact(..).ok_or_else(bad_share)`.
//!
//! Contract, proven for every slice up to 8 bytes and every `total` / `at`
//! (the real 1216/1184 and 1120/1088 cases are the same code, bigger numbers):
//! - it never panics, whatever the peer sends;
//! - it accepts only a share of exactly `total` bytes;
//! - the two parts are `at` and `total - at` bytes long and, put back
//!   together, are the peer's bytes unchanged.

use super::split_exact;

#[kani::proof]
#[kani::unwind(10)]
fn split_share_never_panics_and_keeps_every_byte() {
    let peer: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 8);
    let peer = &peer[..len];
    let total: usize = kani::any();
    let at: usize = kani::any();

    match split_exact(peer, total, at) {
        Some((a, b)) => {
            assert!(peer.len() == total);
            assert!(a.len() == at && b.len() == total - at);
            for i in 0..len {
                let byte = if i < at { a[i] } else { b[i - at] };
                assert!(byte == peer[i]);
            }
        }
        None => assert!(peer.len() != total || at > total),
    }
}

/// The real lengths: exactly the share sizes are accepted, one byte more or
/// less never is. Only lengths matter, so the slices are sized, not filled.
#[kani::proof]
fn real_share_lengths() {
    use super::{CLIENT_SHARE_LEN, CT_LEN, EK_LEN, SERVER_SHARE_LEN};
    assert!(CLIENT_SHARE_LEN == EK_LEN + 32 && SERVER_SHARE_LEN == CT_LEN + 32);
    let client = [0u8; CLIENT_SHARE_LEN + 1];
    let server = [0u8; SERVER_SHARE_LEN + 1];
    assert!(split_exact(&client[..CLIENT_SHARE_LEN], CLIENT_SHARE_LEN, EK_LEN).is_some());
    assert!(split_exact(&client, CLIENT_SHARE_LEN, EK_LEN).is_none());
    assert!(split_exact(&client[..CLIENT_SHARE_LEN - 1], CLIENT_SHARE_LEN, EK_LEN).is_none());
    assert!(split_exact(&server[..SERVER_SHARE_LEN], SERVER_SHARE_LEN, CT_LEN).is_some());
    assert!(split_exact(&server, SERVER_SHARE_LEN, CT_LEN).is_none());
    assert!(split_exact(&server[..SERVER_SHARE_LEN - 1], SERVER_SHARE_LEN, CT_LEN).is_none());
}
