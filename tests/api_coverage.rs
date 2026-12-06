//! Every public piece of the provider is called at least once (0.1.5).
//! Before this, only the paths our own apps use had tests, and three
//! inherited bugs (QUIC decrypt, AES-GCM key export) sat in code no test ran.
//!
//! - a full TLS handshake + application data both ways for EVERY cipher suite
//!   and EVERY key-exchange group (normal and ML-KEM-only lists);
//! - sign -> verify for every signing key type and scheme;
//! - every QUIC key builder: packet keys and header protection round trips.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::quic::{Keys, Version};
use rustls::Side;
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
    SignatureScheme, SupportedCipherSuite,
};
use rustls_pq_rustcrypto::{provider_with, Standby};

fn cert_and_key() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    (
        CertificateDer::from(include_bytes!("fixtures/cert.der").to_vec()),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("fixtures/key.pk8.der").to_vec(),
        )),
    )
}

fn pump(c: &mut ClientConnection, s: &mut ServerConnection) {
    for _ in 0..10 {
        let mut buf = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            s.read_tls(&mut rd).unwrap();
        }
        s.process_new_packets().unwrap();
        let mut buf = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            c.read_tls(&mut rd).unwrap();
        }
        c.process_new_packets().unwrap();
        if !c.is_handshaking() && !s.is_handshaking() && !c.wants_write() && !s.wants_write() {
            return;
        }
    }
}

/// Handshake with exactly this suite and group, then send data both ways.
fn talk(p: CryptoProvider, version: &'static rustls::SupportedProtocolVersion) {
    use std::io::{Read, Write};
    let (cert, key) = cert_and_key();
    let p = Arc::new(p);
    let srv = ServerConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let cli = ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from("localhost").unwrap().to_owned();
    let mut c = ClientConnection::new(Arc::new(cli), name).unwrap();
    let mut s = ServerConnection::new(Arc::new(srv)).unwrap();
    pump(&mut c, &mut s);
    assert!(!c.is_handshaking() && !s.is_handshaking());
    assert_eq!(
        c.negotiated_cipher_suite().unwrap().suite(),
        p.cipher_suites[0].suite()
    );
    assert_eq!(
        c.negotiated_key_exchange_group().unwrap().name(),
        p.kx_groups[0].name()
    );
    c.writer().write_all(b"ping from client").unwrap();
    s.writer().write_all(b"pong from server").unwrap();
    pump(&mut c, &mut s);
    let mut got = [0u8; 16];
    s.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ping from client");
    c.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"pong from server");
}

#[test]
fn every_suite_and_group_completes_a_handshake_and_carries_data() {
    let base = provider_with(Standby::OFF);
    let mlkem_only = provider_with(Standby {
        mlkem_only: true,
        ..Standby::OFF
    });
    let mut groups: Vec<_> = base.kx_groups.clone();
    groups.extend(mlkem_only.kx_groups.iter().copied());
    let mut seen = Vec::new();
    groups.retain(|g| {
        let new = !seen.contains(&g.name());
        seen.push(g.name());
        new
    });
    let mut runs = 0;
    for suite in base.cipher_suites.clone() {
        // The test certificate is ECDSA P-256, so TLS 1.2 ECDHE_RSA suites
        // cannot be negotiated; their AEADs are the same objects as the
        // ECDHE_ECDSA suites' and are covered there.
        let version = match suite {
            SupportedCipherSuite::Tls13(_) => &rustls::version::TLS13,
            SupportedCipherSuite::Tls12(s) => {
                if s.sign.contains(&SignatureScheme::RSA_PSS_SHA256) {
                    continue;
                }
                &rustls::version::TLS12
            }
        };
        for g in &groups {
            if !g.usable_for_version(version.version) {
                continue;
            }
            let mut p = provider_with(Standby::OFF);
            p.cipher_suites = vec![suite];
            p.kx_groups = vec![*g];
            talk(p, version);
            runs += 1;
        }
    }
    // 3 TLS 1.3 suites x 5 groups + 3 TLS 1.2 ECDSA suites x 3 classical groups.
    assert_eq!(runs, 3 * 5 + 3 * 3, "every combination ran");
    assert!(groups.iter().any(|g| g.name() == NamedGroup::MLKEM1024));
}

/// sign -> verify through the provider's own verifiers, for every key type
/// `any_supported_type` loads and every scheme it offers.
#[test]
fn every_signing_key_type_signs_what_the_verifiers_accept() {
    use p256::pkcs8::EncodePrivateKey as _;
    let p = provider_with(Standby::OFF);
    let rng = &mut rand_core::UnwrapErr(getrandom::SysRng);

    let p256k = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
    let p384k = p384::ecdsa::SigningKey::from_slice(&[7u8; 48]).unwrap();
    let edk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let rsak = rsa::PrivateKey::new(rng, 2048).unwrap();
    let pub_p256 = p256k
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    let pub_p384 = p384k
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    let pub_ed = edk.verifying_key().to_bytes().to_vec();
    let pub_rsa = {
        use rsa::pkcs1::EncodeRsaPublicKey as _;
        rsak.to_public_key()
            .to_pkcs1_der()
            .unwrap()
            .as_bytes()
            .to_vec()
    };
    let der = |d: Vec<u8>| PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(d));
    let keys = [
        (
            der(p256k.to_pkcs8_der().unwrap().as_bytes().to_vec()),
            pub_p256,
        ),
        (
            der(p384k.to_pkcs8_der().unwrap().as_bytes().to_vec()),
            pub_p384,
        ),
        (der(edk.to_pkcs8_der().unwrap().as_bytes().to_vec()), pub_ed),
        (
            der(rsak.to_pkcs8_der().unwrap().as_bytes().to_vec()),
            pub_rsa,
        ),
    ];
    let all: Vec<SignatureScheme> = p
        .signature_verification_algorithms
        .mapping
        .iter()
        .map(|(s, _)| *s)
        .collect();
    let mut signed = 0;
    for (key, public) in &keys {
        let sk = rustls_pq_rustcrypto::sign::any_supported_type(key).unwrap();
        for scheme in &all {
            let Some(signer) = sk.choose_scheme(&[*scheme]) else {
                continue;
            };
            let msg = b"the handshake transcript";
            let sig = signer.sign(msg).unwrap();
            let verifiers = p
                .signature_verification_algorithms
                .mapping
                .iter()
                .find(|(s, _)| s == scheme)
                .unwrap()
                .1;
            assert!(
                verifiers
                    .iter()
                    .any(|v| v.verify_signature(public, msg, &sig).is_ok()),
                "{scheme:?} signature did not verify"
            );
            assert!(
                verifiers.iter().all(|v| v
                    .verify_signature(public, b"another message", &sig)
                    .is_err()),
                "{scheme:?} verified the wrong message"
            );
            signed += 1;
        }
    }
    // P-256, P-384, Ed25519 one scheme each; RSA PKCS#1 + PSS x SHA-256/384/512.
    assert_eq!(signed, 3 + 6, "every key type and scheme signed");
}

/// Every QUIC key builder: packet key and header protection round trips.
#[test]
fn every_quic_key_builder_round_trips() {
    use rustls_pq_rustcrypto::quic::KeyBuilder;
    use rustls_pq_rustcrypto::{
        TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
    };
    let t13 = |s| match s {
        SupportedCipherSuite::Tls13(s) => s,
        _ => unreachable!(),
    };
    let pairs = [
        (
            KeyBuilder::new_chacha20(t13(TLS13_CHACHA20_POLY1305_SHA256)),
            TLS13_CHACHA20_POLY1305_SHA256,
        ),
        (
            KeyBuilder::new_aes128(t13(TLS13_AES_128_GCM_SHA256)),
            TLS13_AES_128_GCM_SHA256,
        ),
        (
            KeyBuilder::new_aes256(t13(TLS13_AES_256_GCM_SHA384)),
            TLS13_AES_256_GCM_SHA384,
        ),
    ];
    for (b, s) in pairs {
        let b: &'static KeyBuilder = Box::leak(Box::new(b));
        let suite = t13(s);
        // Keys derived the way QUIC does (RFC 9001 5.2), one per side: what
        // the client encrypts, the server decrypts.
        let cid = [0x83u8, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let cli = Keys::initial(Version::V1, suite, b, &cid, Side::Client);
        let srv = Keys::initial(Version::V1, suite, b, &cid, Side::Server);

        let msg = b"quic packet payload".to_vec();
        let mut buf = msg.clone();
        let tag = cli
            .local
            .packet
            .encrypt_in_place(1, b"hdr", &mut buf)
            .unwrap();
        buf.extend_from_slice(tag.as_ref());
        let plain = srv
            .remote
            .packet
            .decrypt_in_place(1, b"hdr", &mut buf)
            .unwrap();
        assert_eq!(plain, &msg[..]);

        let sample = [0x5au8; 16];
        assert_eq!(cli.local.header.sample_len(), 16);
        let (mut first, mut pn) = (0xc3u8, [1u8, 2, 3, 4]);
        cli.local
            .header
            .encrypt_in_place(&sample, &mut first, &mut pn)
            .unwrap();
        assert_ne!((first, pn), (0xc3, [1, 2, 3, 4]), "header changed");
        srv.remote
            .header
            .decrypt_in_place(&sample, &mut first, &mut pn)
            .unwrap();
        assert_eq!((first, pn), (0xc3, [1, 2, 3, 4]), "header restored");
    }
}
