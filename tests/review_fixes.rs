//! Regressions for the two inherited bugs an outside review found in 0.1.3
//! (fixed in 0.1.4). Both fail on upstream rustls-rustcrypto.

use rustls::crypto::cipher::{AeadKey, Iv};
use rustls::quic::PacketKey as _;
use rustls::{ConnectionTrafficSecrets, SupportedCipherSuite};
use rustls_pq_rustcrypto::{
    TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};

fn tls13(s: SupportedCipherSuite) -> &'static rustls::Tls13CipherSuite {
    match s {
        SupportedCipherSuite::Tls13(s) => s,
        _ => unreachable!(),
    }
}

/// QUIC PacketKey: encrypt then decrypt returns the plaintext (it panicked:
/// the copy-back used the tag-included length).
#[test]
fn quic_packet_key_round_trip() {
    let key = rustls_pq_rustcrypto::quic::PacketKey::new(
        tls13(TLS13_CHACHA20_POLY1305_SHA256),
        AeadKey::from([3u8; 32]),
        Iv::new([5u8; 12]),
    );
    let aad = b"header";
    let msg = b"hello quic payload".to_vec();
    let mut buf = msg.clone();
    let tag = key.encrypt_in_place(7, aad, &mut buf).unwrap();
    buf.extend_from_slice(tag.as_ref());
    assert_eq!(key.decrypt_in_place(7, aad, &mut buf).unwrap(), &msg[..]);
    // A flipped bit is refused, never a panic.
    buf = msg.clone();
    let tag = key.encrypt_in_place(8, aad, &mut buf).unwrap();
    buf.extend_from_slice(tag.as_ref());
    buf[0] ^= 1;
    assert!(key.decrypt_in_place(8, aad, &mut buf).is_err());
}

/// extract_keys (kTLS) names the suite's real cipher (AES-128 was reported
/// as AES-256 in TLS 1.3, and AES-256 as AES-128 in TLS 1.2).
#[test]
fn extracted_secrets_name_the_right_cipher() {
    let k = || AeadKey::from([1u8; 32]);
    let iv = || Iv::new([2u8; 12]);
    let a128 = tls13(TLS13_AES_128_GCM_SHA256).aead_alg.extract_keys(k(), iv()).unwrap();
    assert!(matches!(a128, ConnectionTrafficSecrets::Aes128Gcm { .. }));
    let a256 = tls13(TLS13_AES_256_GCM_SHA384).aead_alg.extract_keys(k(), iv()).unwrap();
    assert!(matches!(a256, ConnectionTrafficSecrets::Aes256Gcm { .. }));
    #[cfg(feature = "tls12")]
    {
        use rustls_pq_rustcrypto::{
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        };
        let tls12 = |s| match s {
            SupportedCipherSuite::Tls12(s) => s,
            _ => unreachable!(),
        };
        let s = tls12(TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
        let x = s.aead_alg.extract_keys(k(), &[2; 4], &[0; 8]).unwrap();
        assert!(matches!(x, ConnectionTrafficSecrets::Aes128Gcm { .. }));
        let s = tls12(TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
        let x = s.aead_alg.extract_keys(k(), &[2; 4], &[0; 8]).unwrap();
        assert!(matches!(x, ConnectionTrafficSecrets::Aes256Gcm { .. }));
    }
}
