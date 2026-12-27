//! ML-DSA signing keys (sign/mldsa.rs): files written by OpenSSL load, what
//! they sign passes this crate's own (Wycheproof-tested) verifiers, whole
//! TLS 1.3 handshakes run on ML-DSA certificates, and a peer that did not
//! switch ML-DSA on never sees one.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{
    alg_id, AlgorithmIdentifier, CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::{public_key_to_spki, SigningKey};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, SignatureScheme,
};
use rustls_pq_rustcrypto::sign::any_supported_type;
use rustls_pq_rustcrypto::sign::mldsa::{MlDsa44SigningKey, MlDsa65SigningKey, MlDsa87SigningKey};
use rustls_pq_rustcrypto::{provider_with, Standby};

const ON: Standby = Standby {
    mldsa_certs: true,
    mlkem_only: false,
};

const KEY_87: &[u8] = include_bytes!("fixtures/mldsa87_key.pk8.der");

/// Scheme, X.509 algorithm, certificate, key (seed and expanded key).
type Case = (
    SignatureScheme,
    AlgorithmIdentifier,
    &'static [u8],
    &'static [u8],
);

const CASES: [Case; 3] = [
    (
        SignatureScheme::ML_DSA_44,
        alg_id::ML_DSA_44,
        include_bytes!("fixtures/mldsa44_cert.der"),
        include_bytes!("fixtures/mldsa44_key.pk8.der"),
    ),
    (
        SignatureScheme::ML_DSA_65,
        alg_id::ML_DSA_65,
        include_bytes!("fixtures/mldsa65_cert.der"),
        include_bytes!("fixtures/mldsa65_key.pk8.der"),
    ),
    (
        SignatureScheme::ML_DSA_87,
        alg_id::ML_DSA_87,
        include_bytes!("fixtures/mldsa87_cert.der"),
        KEY_87,
    ),
];

fn pk8(der: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.to_vec()))
}

fn load(der: &[u8]) -> Result<Arc<dyn SigningKey>, rustls::Error> {
    any_supported_type(&pk8(der))
}

/// The public key bytes without the SubjectPublicKeyInfo around them.
fn raw(spki: &[u8], alg: AlgorithmIdentifier) -> Vec<u8> {
    // SEQUENCE (4), AlgorithmIdentifier SEQUENCE (2 + n), BIT STRING (4 + 1).
    spki[4 + 2 + alg.as_ref().len() + 5..].to_vec()
}

fn verifies(alg: AlgorithmIdentifier, public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    provider_with(ON)
        .signature_verification_algorithms
        .all
        .iter()
        .find(|v| v.public_key_alg_id() == alg)
        .expect("verifier present when switched on")
        .verify_signature(public, msg, sig)
        .is_ok()
}

#[test]
fn openssl_keys_load_sign_and_verify() {
    for (scheme, alg, cert, key) in CASES {
        let key = load(key).unwrap();
        let spki = key.public_key().unwrap();
        assert!(
            cert.windows(spki.len()).any(|w| w == spki.as_ref()),
            "{scheme:?}: not the public key OpenSSL put in the certificate"
        );
        assert!(key.choose_scheme(&[SignatureScheme::ED25519]).is_none());
        let signer = key
            .choose_scheme(&[SignatureScheme::ED25519, scheme])
            .unwrap();
        assert_eq!(signer.scheme(), scheme);
        let public = raw(&spki, alg);
        let (a, b) = (
            signer.sign(b"hello").unwrap(),
            signer.sign(b"hello").unwrap(),
        );
        assert_ne!(a, b, "{scheme:?}: signing must be randomized");
        for sig in [&a, &b] {
            assert!(verifies(alg, &public, b"hello", sig));
            assert!(!verifies(alg, &public, b"hellp", sig));
        }
    }
}

#[test]
fn seed_only_and_both_are_the_same_key() {
    let both = load(KEY_87).unwrap();
    let seed = load(include_bytes!("fixtures/mldsa87_key_seed.pk8.der")).unwrap();
    assert_eq!(both.public_key(), seed.public_key());
}

#[test]
fn bad_key_files_are_refused() {
    let expanded_only = include_bytes!("fixtures/mldsa87_key_expanded.pk8.der");
    assert!(load(expanded_only).is_err(), "expanded key without a seed");

    // Seed and expanded key that do not belong together (RFC 9881).
    let mut differ = KEY_87.to_vec();
    *differ.last_mut().unwrap() ^= 1;
    let e = MlDsa87SigningKey::try_from(&pk8(&differ)).unwrap_err();
    assert!(e.to_string().contains("differ"), "{e}");

    // Cut short anywhere: an error, never a panic.
    for n in 0..KEY_87.len() {
        assert!(load(&KEY_87[..n]).is_err(), "cut at {n}");
    }
    // The key of one level is never taken for another.
    assert!(MlDsa65SigningKey::try_from(&pk8(KEY_87)).is_err());
    assert!(MlDsa44SigningKey::try_from(&pk8(KEY_87)).is_err());
    for n in [0, 31, 33, 64] {
        assert!(MlDsa87SigningKey::from_seed(&vec![7; n]).is_err());
    }
    let shown = format!("{:?}", MlDsa87SigningKey::from_seed(&[7; 32]).unwrap());
    assert_eq!(shown, "MlDsa87SigningKey { .. }");
}

/// Wycheproof's signing vectors: the seed gives their public key, and what we
/// sign with it verifies under THEIR public key.
#[test]
fn wycheproof_seeds() {
    use wycheproof::mldsa_sign::{TestName, TestSet};
    let mut run = 0;
    macro_rules! level {
        ($name:expr, $key:ty, $alg:expr) => {
            for group in TestSet::load($name).unwrap().test_groups {
                let Some(seed) = group.privseed.as_ref() else {
                    continue;
                };
                let key = <$key>::from_seed(seed);
                if seed.len() != 32 {
                    assert!(key.is_err());
                    continue;
                }
                let key = key.unwrap();
                let Some(public) = group.pubkey.as_ref() else {
                    continue;
                };
                assert_eq!(key.public_key_der(), public_key_to_spki(&$alg, &**public));
                for msg in group.tests.iter().filter_map(|t| t.msg.as_ref()).take(3) {
                    let sig = rustls::sign::Signer::sign(&key, msg).unwrap();
                    assert!(verifies($alg, public, msg, &sig));
                    run += 1;
                }
            }
        };
    }
    level!(
        TestName::MlDsa44SignSeed,
        MlDsa44SigningKey,
        alg_id::ML_DSA_44
    );
    level!(
        TestName::MlDsa65SignSeed,
        MlDsa65SigningKey,
        alg_id::ML_DSA_65
    );
    level!(
        TestName::MlDsa87SignSeed,
        MlDsa87SigningKey,
        alg_id::ML_DSA_87
    );
    assert!(run >= 30, "only {run} vectors ran");
}

/// A handshake in memory on this certificate; `mutual`: the client shows it too.
fn handshake(
    cli: CryptoProvider,
    srv: CryptoProvider,
    cert: &[u8],
    key: &[u8],
    mutual: bool,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<(), rustls::Error> {
    let cert = CertificateDer::from(cert.to_vec());
    let (cli, srv) = (Arc::new(cli), Arc::new(srv));
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone())?;
    let roots = Arc::new(roots);

    let b = ServerConfig::builder_with_provider(srv.clone()).with_protocol_versions(versions)?;
    let b = if mutual {
        let v = WebPkiClientVerifier::builder_with_provider(roots.clone(), srv);
        b.with_client_cert_verifier(v.build().unwrap())
    } else {
        b.with_no_client_auth()
    };
    let srv = b.with_single_cert(vec![cert.clone()], pk8(key))?;
    let b = ClientConfig::builder_with_provider(cli)
        .with_protocol_versions(versions)?
        .with_root_certificates(roots);
    let cli = if mutual {
        b.with_client_auth_cert(vec![cert], pk8(key))?
    } else {
        b.with_no_client_auth()
    };

    let mut c = ClientConnection::new(Arc::new(cli), ServerName::try_from("localhost").unwrap())?;
    let mut s = ServerConnection::new(Arc::new(srv))?;
    for _ in 0..10 {
        let mut buf = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            s.read_tls(&mut rd).unwrap();
            s.process_new_packets()?;
        }
        let mut buf = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            c.read_tls(&mut rd).unwrap();
            c.process_new_packets()?;
        }
        if !c.is_handshaking() && !s.is_handshaking() {
            assert_eq!(s.peer_certificates().is_some(), mutual);
            return Ok(());
        }
    }
    panic!("handshake did not finish");
}

const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

#[test]
fn handshakes_on_mldsa_certificates() {
    for (scheme, _, cert, key) in CASES {
        for mutual in [false, true] {
            handshake(
                provider_with(ON),
                provider_with(ON),
                cert,
                key,
                mutual,
                TLS13,
            )
            .unwrap_or_else(|e| panic!("{scheme:?} mutual {mutual}: {e}"));
        }
    }
}

/// Signing needs no switch on the server; the client decides.
#[test]
fn the_verifying_side_decides() {
    let (_, _, cert, key) = CASES[2];
    let off = || provider_with(Standby::OFF);
    handshake(provider_with(ON), off(), cert, key, false, TLS13).unwrap();
    assert!(handshake(off(), provider_with(ON), cert, key, false, TLS13).is_err());
}

#[cfg(feature = "tls12")]
#[test]
fn never_in_tls12() {
    let (_, _, cert, key) = CASES[2];
    let v = &[&rustls::version::TLS12];
    assert!(handshake(provider_with(ON), provider_with(ON), cert, key, false, v).is_err());
}
