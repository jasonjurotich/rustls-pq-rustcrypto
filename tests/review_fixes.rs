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
    let a128 = tls13(TLS13_AES_128_GCM_SHA256)
        .aead_alg
        .extract_keys(k(), iv())
        .unwrap();
    assert!(matches!(a128, ConnectionTrafficSecrets::Aes128Gcm { .. }));
    let a256 = tls13(TLS13_AES_256_GCM_SHA384)
        .aead_alg
        .extract_keys(k(), iv())
        .unwrap();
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

// ── 0.1.5: findings of the independent review ───────────────────────────────

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// ChaCha20 header protection with the peer's sample = last block counter:
/// an error or a mask, never a panic (it panicked before 0.1.5).
#[test]
fn quic_chacha_header_protection_survives_counter_max() {
    use rustls::quic::HeaderProtectionKey as _;
    use rustls_pq_rustcrypto::quic::{HeaderCipher, HeaderProtectionKey};
    let hp = HeaderProtectionKey::new(AeadKey::from([9u8; 32]), HeaderCipher::ChaCha20);
    let mut sample = [0u8; 16];
    sample[..4].copy_from_slice(&[0xff; 4]);
    let (mut first, mut pn) = (0xc3u8, [1u8, 2, 3, 4]);
    let _ = hp.encrypt_in_place(&sample, &mut first, &mut pn);
}

/// AES-128 QUIC keys interoperate: RFC 9001 Appendix A.1 client Initial
/// secrets (DCID 8394c8f03e515708) give the RFC key and IV, and the packet is
/// real AES-128-GCM (before 0.1.5 it was ChaCha20-Poly1305 with 32-byte keys).
#[test]
fn quic_aes128_matches_rfc9001_initial_keys() {
    use aes_gcm::aead::{AeadInOut, KeyInit};
    use rustls::quic::{Keys, Version};
    use rustls::Side;
    use rustls_pq_rustcrypto::quic::KeyBuilder;
    let suite = tls13(TLS13_AES_128_GCM_SHA256);
    let b: &'static KeyBuilder = Box::leak(Box::new(KeyBuilder::new_aes128(suite)));
    assert_eq!(rustls::quic::Algorithm::aead_key_len(b), 16);
    let cid = hex("8394c8f03e515708");
    let keys = Keys::initial(Version::V1, suite, b, &cid, Side::Client);
    let msg = b"rfc 9001 initial packet".to_vec();
    let mut ours = msg.clone();
    let tag = keys
        .local
        .packet
        .encrypt_in_place(2, b"hdr", &mut ours)
        .unwrap();
    // RFC 9001 A.1 client: key 1f369613dd76d5467730efcbe3b1a22d,
    // iv fa044b2f42a3fd3b46fb255c; nonce = iv XOR packet number 2.
    let aes = aes_gcm::Aes128Gcm::new_from_slice(&hex("1f369613dd76d5467730efcbe3b1a22d")).unwrap();
    let mut nonce: [u8; 12] = hex("fa044b2f42a3fd3b46fb255c").try_into().unwrap();
    nonce[11] ^= 2;
    let mut want = msg.clone();
    let want_tag = aes
        .encrypt_inout_detached(&nonce.into(), b"hdr", want.as_mut_slice().into())
        .unwrap();
    assert_eq!(ours, want, "AES-128-GCM ciphertext matches the RFC keys");
    assert_eq!(tag.as_ref(), want_tag.as_slice());
}

fn p256_pair() -> (p256::ecdsa::SigningKey, Vec<u8>, Vec<u8>) {
    let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
    let full = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
    let compressed = sk.verifying_key().to_sec1_point(true).as_bytes().to_vec();
    (sk, full, compressed)
}

/// RFC 8446 4.2.8.2: P-256/P-384 key shares must be uncompressed.
#[test]
fn compressed_key_shares_are_refused() {
    let (_, full, compressed) = p256_pair();
    let p = rustls_pq_rustcrypto::provider();
    let g = p
        .kx_groups
        .iter()
        .find(|g| g.name() == rustls::NamedGroup::secp256r1)
        .unwrap();
    assert!(g.start().unwrap().complete(&full).is_ok());
    assert!(g.start().unwrap().complete(&compressed).is_err());
}

/// Certificate keys: compressed ECDSA points are refused, like webpki + ring.
#[test]
fn compressed_certificate_keys_are_refused() {
    use p256::ecdsa::signature::Signer;
    use rustls::pki_types::alg_id;
    let (sk, full, compressed) = p256_pair();
    let sig: p256::ecdsa::DerSignature = sk.sign(b"msg");
    let v = rustls_pq_rustcrypto::provider()
        .signature_verification_algorithms
        .all
        .iter()
        .copied()
        .find(|v| {
            v.public_key_alg_id() == alg_id::ECDSA_P256
                && v.signature_alg_id() == alg_id::ECDSA_SHA256
        })
        .unwrap();
    assert!(v.verify_signature(&full, b"msg", sig.as_bytes()).is_ok());
    assert!(v
        .verify_signature(&compressed, b"msg", sig.as_bytes())
        .is_err());
}

/// Signing keys report their public key, so rustls refuses a certificate
/// paired with the wrong key when the config is built.
#[test]
fn signing_keys_report_their_public_key() {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::sign::CertifiedKey;
    let cert = CertificateDer::from(include_bytes!("fixtures/cert.der").to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        include_bytes!("fixtures/key.pk8.der").to_vec(),
    ));
    let sk = rustls_pq_rustcrypto::sign::any_supported_type(&key).unwrap();
    assert!(sk.public_key().is_some());
    assert!(CertifiedKey::new(vec![cert.clone()], sk)
        .keys_match()
        .is_ok());
    let other = {
        use p256::pkcs8::EncodePrivateKey;
        let k = p256::ecdsa::SigningKey::from_slice(&[8u8; 32]).unwrap();
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            k.to_pkcs8_der().unwrap().as_bytes().to_vec(),
        ))
    };
    let wrong = rustls_pq_rustcrypto::sign::any_supported_type(&other).unwrap();
    assert!(CertifiedKey::new(vec![cert], wrong).keys_match().is_err());
}

/// RSA signing keys under 2048 bits are refused at load.
#[test]
fn small_rsa_keys_are_refused() {
    use rsa::pkcs8::EncodePrivateKey;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let rng = &mut rand_core::UnwrapErr(getrandom::SysRng);
    let k = rsa::PrivateKey::new(rng, 1024).unwrap();
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        k.to_pkcs8_der().unwrap().as_bytes().to_vec(),
    ));
    assert!(rustls_pq_rustcrypto::sign::any_supported_type(&der).is_err());
}
