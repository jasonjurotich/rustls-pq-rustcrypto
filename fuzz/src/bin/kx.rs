//! Peer key shares (classic, hybrid and ML-KEM-only groups). Must never panic.
use rustls_pq_rustcrypto::{provider_with, Standby};

pure_fuzz::fuzz_target!(|b: &[u8]| {
    let Some((&k, peer)) = b.split_first() else {
        return;
    };
    let p = provider_with(Standby { mldsa_certs: false, mlkem_only: k & 1 == 1 });
    let g = p.kx_groups[usize::from(k >> 1) % p.kx_groups.len()];
    if k & 2 == 0 {
        if let Ok(s) = g.start() {
            let _ = s.complete(peer);
        }
    } else {
        let _ = g.start_and_complete(peer);
    }
});
