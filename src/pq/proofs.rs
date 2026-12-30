//! Kani proofs for the hybrid key share glue (dev tool only; nothing here is
//! compiled into the crate). Run: `cargo kani` in the repo root.
//!
//! Contract of `split_share`, proven for every slice up to 8 bytes and every
//! `total` / `at` value (the real 1216/1184 and 1120/1088 cases are the same
//! code with bigger numbers):
//! - it never panics, whatever the peer sends;
//! - it accepts only a share of exactly `total` bytes;
//! - the two parts are `at` and `total - at` bytes long and, put back
//!   together, are the peer's bytes unchanged.

use super::split_share;

#[kani::proof]
#[kani::unwind(10)]
fn split_share_never_panics_and_keeps_every_byte() {
    let peer: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 8);
    let peer = &peer[..len];
    let total: usize = kani::any();
    let at: usize = kani::any();

    match split_share(peer, total, at) {
        Ok((a, b)) => {
            assert!(peer.len() == total);
            assert!(a.len() == at && b.len() == total - at);
            for i in 0..len {
                let byte = if i < at { a[i] } else { b[i - at] };
                assert!(byte == peer[i]);
            }
        }
        Err(_) => assert!(peer.len() != total || at > total),
    }
}

/// The real lengths: exactly the share sizes are accepted, one byte more or
/// less never is.
#[kani::proof]
fn real_share_lengths() {
    use super::{CLIENT_SHARE_LEN, CT_LEN, EK_LEN, SERVER_SHARE_LEN};
    assert!(CLIENT_SHARE_LEN == EK_LEN + 32 && SERVER_SHARE_LEN == CT_LEN + 32);
    let client = [0u8; CLIENT_SHARE_LEN + 1];
    let server = [0u8; SERVER_SHARE_LEN + 1];
    assert!(split_share(&client[..CLIENT_SHARE_LEN], CLIENT_SHARE_LEN, EK_LEN).is_ok());
    assert!(split_share(&client, CLIENT_SHARE_LEN, EK_LEN).is_err());
    assert!(split_share(&client[..CLIENT_SHARE_LEN - 1], CLIENT_SHARE_LEN, EK_LEN).is_err());
    assert!(split_share(&server[..SERVER_SHARE_LEN], SERVER_SHARE_LEN, CT_LEN).is_ok());
    assert!(split_share(&server, SERVER_SHARE_LEN, CT_LEN).is_err());
    assert!(split_share(&server[..SERVER_SHARE_LEN - 1], SERVER_SHARE_LEN, CT_LEN).is_err());
}
