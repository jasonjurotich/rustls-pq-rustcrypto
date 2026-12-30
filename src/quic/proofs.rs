//! Kani proofs for QUIC header protection (RFC 9001 §5.4.1), the part of
//! this crate that reads bytes a peer controls before anything is
//! authenticated. Dev tool only. Run: `cargo kani` in the repo root.
//!
//! Contract of `HeaderProtectionKey::xor_in_place`, proven for EVERY mask,
//! EVERY first byte and EVERY packet number of 0 to 5 bytes:
//! - it never panics;
//! - a packet number longer than 4 bytes is refused and nothing is changed;
//! - protecting and then removing the protection gives back exactly the
//!   original first byte and packet number (so the packet-number length is
//!   read the same way on both sides);
//! - the header-form bit (0x80) is never changed, and bytes of the packet
//!   number beyond the length announced in the first byte are never changed.

use super::{HeaderProtectionKey, MASK_LEN, MAX_PN_LEN};

#[kani::proof]
#[kani::unwind(7)]
fn header_protection_round_trip() {
    let mask: [u8; MASK_LEN] = kani::any();
    let first0: u8 = kani::any();
    let pn0: [u8; MAX_PN_LEN + 1] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= MAX_PN_LEN + 1);

    let mut first = first0;
    let mut pn = pn0;
    let protect = HeaderProtectionKey::xor_in_place(&mask, &mut first, &mut pn[..len], false);

    if len > MAX_PN_LEN {
        assert!(protect.is_err());
        assert!(first == first0 && pn == pn0);
        return;
    }
    assert!(protect.is_ok());
    assert!(first & 0x80 == first0 & 0x80);

    let pn_len = (first0 & 0x03) as usize + 1;
    for i in 0..len {
        if i >= pn_len {
            assert!(pn[i] == pn0[i]);
        }
    }

    let unprotect = HeaderProtectionKey::xor_in_place(&mask, &mut first, &mut pn[..len], true);
    assert!(unprotect.is_ok());
    assert!(first == first0);
    assert!(pn == pn0);
}
