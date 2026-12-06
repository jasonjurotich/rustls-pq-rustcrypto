//! Standby switches (standby.rs): OFF changes nothing; "ML-KEM only" offers
//! ML-KEM-1024 then X25519MLKEM768 and never a classical-only group.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
};
use rustls_pq_rustcrypto::{provider_with, Standby};

const MLKEM_ONLY: Standby = Standby {
    mldsa_certs: false,
    mlkem_only: true,
};

fn names(p: &CryptoProvider) -> Vec<NamedGroup> {
    p.kx_groups.iter().map(|g| g.name()).collect()
}

/// Runs a TLS 1.3 handshake in memory; returns the negotiated group.
fn handshake(cli: CryptoProvider, srv: CryptoProvider) -> Result<NamedGroup, rustls::Error> {
    let cert = CertificateDer::from(include_bytes!("fixtures/cert.der").to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        include_bytes!("fixtures/key.pk8.der").to_vec(),
    ));
    let srv = ServerConfig::builder_with_provider(Arc::new(srv))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)?;
    let mut roots = RootCertStore::empty();
    roots.add(cert)?;
    let cli = ClientConfig::builder_with_provider(Arc::new(cli))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from("localhost").unwrap().to_owned();
    let mut c = ClientConnection::new(Arc::new(cli), name)?;
    let mut s = ServerConnection::new(Arc::new(srv))?;
    for _ in 0..10 {
        let mut buf = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            s.read_tls(&mut rd).unwrap();
        }
        s.process_new_packets()?;
        let mut buf = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            c.read_tls(&mut rd).unwrap();
        }
        c.process_new_packets()?;
        if !c.is_handshaking() && !s.is_handshaking() {
            let g = c.negotiated_key_exchange_group().unwrap().name();
            assert_eq!(g, s.negotiated_key_exchange_group().unwrap().name());
            return Ok(g);
        }
    }
    panic!("handshake did not finish");
}

#[test]
fn off_is_the_normal_provider() {
    let base = provider_with(Standby::OFF);
    assert_eq!(
        names(&base),
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1
        ]
    );
    assert_eq!(names(&rustls_pq_rustcrypto::provider()), names(&base));
    assert_eq!(Standby::default(), Standby::OFF);
}

#[test]
fn mlkem_only_offers_no_classical_group() {
    assert_eq!(
        names(&provider_with(MLKEM_ONLY)),
        [NamedGroup::MLKEM1024, NamedGroup::X25519MLKEM768]
    );
}

#[test]
fn mlkem_only_both_sides_negotiates_mlkem1024() {
    let g = handshake(provider_with(MLKEM_ONLY), provider_with(MLKEM_ONLY)).unwrap();
    assert_eq!(g, NamedGroup::MLKEM1024);
}

#[test]
fn mlkem_only_client_with_normal_server_uses_the_hybrid() {
    let g = handshake(provider_with(MLKEM_ONLY), provider_with(Standby::OFF)).unwrap();
    assert_eq!(g, NamedGroup::X25519MLKEM768);
}

#[test]
fn mlkem_only_refuses_a_classical_only_peer() {
    let mut classical = provider_with(Standby::OFF);
    classical
        .kx_groups
        .retain(|g| g.name() == NamedGroup::X25519);
    assert!(handshake(provider_with(MLKEM_ONLY), classical).is_err());
}
