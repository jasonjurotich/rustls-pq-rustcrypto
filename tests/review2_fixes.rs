//! Regressions for the second, complete independent review of 0.1.5 (fixed in
//! 0.1.6): ChaCha20 QUIC header protection at counter 0xffffffff, zeroize of
//! the traffic-key ciphers, and the RSA signing-key bit count. Each failed on 0.1.5.

use rustls::crypto::cipher::AeadKey;

// ---------- reference ChaCha20 block (RFC 8439 2.3) ----------
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}
fn chacha_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut s = [0u32; 16];
    s[0] = 0x61707865;
    s[1] = 0x3320646e;
    s[2] = 0x79622d32;
    s[3] = 0x6b206574;
    for i in 0..8 {
        s[4 + i] = u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap());
    }
    s[12] = counter;
    for i in 0..3 {
        s[13 + i] = u32::from_le_bytes(nonce[4 * i..4 * i + 4].try_into().unwrap());
    }
    let init = s;
    for _ in 0..10 {
        qr(&mut s, 0, 4, 8, 12);
        qr(&mut s, 1, 5, 9, 13);
        qr(&mut s, 2, 6, 10, 14);
        qr(&mut s, 3, 7, 11, 15);
        qr(&mut s, 0, 5, 10, 15);
        qr(&mut s, 1, 6, 11, 12);
        qr(&mut s, 2, 7, 8, 13);
        qr(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&s[i].wrapping_add(init[i]).to_le_bytes());
    }
    out
}

/// RFC 9001 5.4.4: mask = ChaCha20(hp_key, counter=sample[0..4], nonce=sample[4..16], {0}*5).
/// Every 32-bit counter is valid, including 0xffffffff.
#[test]
fn quic_chacha_hp_counter_max_gives_rfc_mask() {
    use rustls::quic::HeaderProtectionKey as _;
    use rustls_pq_rustcrypto::quic::{HeaderCipher, HeaderProtectionKey};
    let key = [9u8; 32];
    // sanity: the reference agrees with the provider at an ordinary counter
    for ctr in [0u32, 1, 0x1234_5678, u32::MAX - 1, u32::MAX] {
        let mut sample = [0x5au8; 16];
        sample[..4].copy_from_slice(&ctr.to_le_bytes());
        let blk = chacha_block(&key, ctr, sample[4..].try_into().unwrap());
        let hp = HeaderProtectionKey::new(AeadKey::from(key), HeaderCipher::ChaCha20);
        // short header, pn_len 4: first ^= mask[0] & 0x1f, pn ^= mask[1..5]
        let (mut first, mut pn) = (0x43u8, [0u8; 4]);
        let r = hp.encrypt_in_place(&sample, &mut first, &mut pn);
        assert!(r.is_ok(), "counter {ctr:#x}: {r:?}");
        assert_eq!(first, 0x43 ^ (blk[0] & 0x1f), "counter {ctr:#x}");
        assert_eq!(pn, [blk[1], blk[2], blk[3], blk[4]], "counter {ctr:#x}");
    }
}

// ---------- zeroize-on-drop of traffic-key objects ----------
/// Compiles only if T wipes itself on drop: a missing feature is a build
/// failure of this test, not a runtime surprise.
#[cfg(feature = "zeroize")]
fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>() {}

/// With the default `zeroize` feature on, the AEAD objects that hold the
/// TLS / QUIC traffic keys (gcm.rs, chacha20.rs, quic.rs) must wipe them on drop,
/// as rustls's own AeadKey does.
#[cfg(feature = "zeroize")]
#[test]
fn traffic_key_ciphers_zeroize_on_drop() {
    wipes_on_drop::<aes_gcm::Aes128Gcm>();
    wipes_on_drop::<aes_gcm::Aes256Gcm>();
    wipes_on_drop::<chacha20poly1305::ChaCha20Poly1305>();
}

/// sign/rsa.rs checks size()*8 (bytes), verify/rsa.rs checks the real bit
/// width: a 2047-bit key loads, signs, and this same provider's verifier
/// refuses every signature it makes.
#[test]
fn rsa_signing_key_range_matches_verifier_range() {
    use rsa::pkcs1::EncodeRsaPublicKey;
    use rsa::pkcs8::EncodePrivateKey;
    use rustls::pki_types::{alg_id, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::SignatureScheme;
    let rng = &mut rand_core::UnwrapErr(getrandom::SysRng);
    let k = rsa::PrivateKey::new(rng, 2047).unwrap();
    let spki_pkcs1 = k.to_public_key().to_pkcs1_der().unwrap();
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        k.to_pkcs8_der().unwrap().as_bytes().to_vec(),
    ));
    let loaded = rustls_pq_rustcrypto::sign::any_supported_type(&der);
    let Ok(key) = loaded else { return }; // refused at load: consistent
    let signer = key
        .choose_scheme(&[SignatureScheme::RSA_PSS_SHA256])
        .unwrap();
    let sig = signer.sign(b"hello").unwrap();
    let p = rustls_pq_rustcrypto::provider();
    let v = p
        .signature_verification_algorithms
        .all
        .iter()
        .find(|a| a.signature_alg_id() == alg_id::RSA_PSS_SHA256)
        .unwrap();
    let r = v.verify_signature(spki_pkcs1.as_bytes(), b"hello", &sig);
    assert!(
        r.is_ok(),
        "2047-bit RSA key was ACCEPTED by load_private_key but its RSA-PSS-SHA256 signature is REFUSED by the provider's verifier: {r:?}"
    );
}

/// The 0.1.4 zeroize forwarding itself.
#[cfg(feature = "zeroize")]
#[test]
fn prior_fix_zeroize_forwarding_holds() {
    wipes_on_drop::<ml_kem::DecapsulationKey768>();
    wipes_on_drop::<ml_kem::DecapsulationKey1024>();
    wipes_on_drop::<x25519_dalek::EphemeralSecret>();
    wipes_on_drop::<ed25519_dalek::SigningKey>();
    wipes_on_drop::<p256::ecdh::EphemeralSecret>();
}
