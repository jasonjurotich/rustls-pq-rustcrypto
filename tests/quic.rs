//! QUIC through the provider's own suites (0.1.16): the RFC 9001 Appendix A
//! keys, and whole handshakes whose keys work in both directions.
#![cfg(feature = "std")]

use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::quic::{ClientConnection, KeyChange, Keys, ServerConnection, Space, Version};
use rustls::{ClientConfig, RootCertStore, ServerConfig, Side, SupportedCipherSuite};
use rustls_pq_rustcrypto::{
    provider_with, Standby, TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384,
    TLS13_CHACHA20_POLY1305_SHA256,
};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn suite(s: SupportedCipherSuite) -> rustls::quic::Suite {
    s.tls13().unwrap().quic_suite().expect("QUIC keys")
}

#[test]
fn every_tls13_suite_has_quic() {
    for s in provider_with(Standby::OFF).cipher_suites {
        assert!(s.tls13().is_none_or(|s| s.quic_suite().is_some()), "{s:?}");
    }
}

/// RFC 9001 A.2: header protection of the client's Initial packet (the packet
/// keys of A.1 are checked in review_fixes.rs).
#[test]
fn rfc9001_initial_header() {
    let keys =
        suite(TLS13_AES_128_GCM_SHA256).keys(&hex("8394c8f03e515708"), Side::Client, Version::V1);
    let sample = hex("d1b1c98dd7689fb8ec11d242b123dc9b");
    let (mut first, mut pn) = (0xc3, [0, 0, 0, 2]);
    keys.local
        .header
        .encrypt_in_place(&sample, &mut first, &mut pn)
        .unwrap();
    assert_eq!((first, pn.to_vec()), (0xc0, hex("7b9aec34")));
}

fn works(from: &Keys, to: &Keys) {
    let msg = b"a quic packet".to_vec();
    let mut buf = msg.clone();
    let tag = from
        .local
        .packet
        .encrypt_in_place(9, b"header", &mut buf)
        .unwrap();
    assert_ne!(buf, msg);
    buf.extend_from_slice(tag.as_ref());
    let mut bad = buf.clone();
    bad[0] ^= 1;
    let open = &to.remote.packet;
    assert!(open.decrypt_in_place(9, b"header", &mut bad).is_err());
    assert_eq!(
        open.decrypt_in_place(9, b"header", &mut buf).unwrap(),
        &msg[..]
    );

    let (mut first, mut pn) = (0x43, [1, 2, 3, 4]);
    let sample = [7; 16];
    from.local
        .header
        .encrypt_in_place(&sample, &mut first, &mut pn)
        .unwrap();
    to.remote
        .header
        .decrypt_in_place(&sample, &mut first, &mut pn)
        .unwrap();
    assert_eq!((first, pn), (0x43, [1, 2, 3, 4]));
}

fn handshake(chosen: SupportedCipherSuite, standby: Standby, cert: &[u8], key: &[u8]) {
    // QUIC always needs AES-128 on the list, for the first packets.
    let mut provider = provider_with(standby);
    provider.cipher_suites = vec![chosen];
    if chosen != TLS13_AES_128_GCM_SHA256 {
        provider.cipher_suites.push(TLS13_AES_128_GCM_SHA256);
    }
    let provider = Arc::new(provider);
    let cert = CertificateDer::from(cert.to_vec());
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let tls13 = &[&rustls::version::TLS13];
    let srv = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(tls13)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
        )
        .unwrap();
    let cli = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(tls13)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from("localhost").unwrap();
    let mut c =
        ClientConnection::new(Arc::new(cli), Version::V1, name, b"client".to_vec()).unwrap();
    let mut s = ServerConnection::new(Arc::new(srv), Version::V1, b"server".to_vec()).unwrap();

    let (mut ck, mut sk) = (Vec::new(), Vec::new());
    // Messages travel in the space of the keys the sender last switched to.
    let space = |keys: &Vec<KeyChange>| match keys.len() {
        0 => Space::Initial,
        1 => Space::Handshake,
        _ => Space::ApplicationData,
    };
    for _ in 0..12 {
        let (mut buf, at) = (Vec::new(), space(&ck));
        ck.extend(c.write_hs(&mut buf));
        s.read_hs_in_space(&buf, at).unwrap();
        let (mut buf, at) = (Vec::new(), space(&sk));
        sk.extend(s.write_hs(&mut buf));
        c.read_hs_in_space(&buf, at).unwrap();
    }
    assert!(!c.is_handshaking() && !s.is_handshaking());
    assert_eq!(c.negotiated_cipher_suite(), Some(chosen));
    assert_eq!(s.quic_transport_parameters(), Some(&b"client"[..]));
    assert_eq!(ck.len(), 2, "handshake keys, then data keys");
    assert_eq!(sk.len(), 2);
    for (a, b) in ck.into_iter().zip(sk) {
        match (a, b) {
            (KeyChange::Handshake { keys: a }, KeyChange::Handshake { keys: b }) => {
                works(&a, &b);
                works(&b, &a);
            }
            (
                KeyChange::OneRtt {
                    keys: a,
                    next: mut n,
                },
                KeyChange::OneRtt {
                    keys: b,
                    next: mut m,
                },
            ) => {
                works(&a, &b);
                works(&b, &a);
                // The key update of a long connection (RFC 9001 6).
                let (n, m) = (n.next_packet_keys(), m.next_packet_keys());
                let mut buf = b"after the update".to_vec();
                let tag = n.local.encrypt_in_place(1, b"", &mut buf).unwrap();
                buf.extend_from_slice(tag.as_ref());
                let plain = m.remote.decrypt_in_place(1, b"", &mut buf).unwrap();
                assert_eq!(plain, b"after the update");
            }
            _ => panic!("the two sides changed keys in a different order"),
        }
    }
}

#[test]
fn quic_handshakes() {
    for s in [
        TLS13_AES_256_GCM_SHA384,
        TLS13_AES_128_GCM_SHA256,
        TLS13_CHACHA20_POLY1305_SHA256,
    ] {
        handshake(
            s,
            Standby::OFF,
            include_bytes!("fixtures/cert.der"),
            include_bytes!("fixtures/key.pk8.der"),
        );
    }
}

/// Everything at once: QUIC, AES-256 and an ML-DSA-87 certificate.
#[test]
fn quic_on_an_mldsa87_certificate() {
    handshake(
        TLS13_AES_256_GCM_SHA384,
        Standby {
            mldsa_certs: true,
            mlkem_only: false,
        },
        include_bytes!("fixtures/mldsa87_cert.der"),
        include_bytes!("fixtures/mldsa87_key.pk8.der"),
    );
}
