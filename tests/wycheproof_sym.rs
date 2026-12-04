//! Google Wycheproof vectors for the symmetric side: HKDF (through the
//! provider's own TLS 1.3 key schedule) and the AEADs every record is sealed
//! with (AES-GCM, ChaCha20-Poly1305, on the exact crates the provider uses).

mod common;

use common::Tally;
use rustls::SupportedCipherSuite;
use rustls::crypto::tls13::Hkdf;
use wycheproof::TestResult;

fn tls13_hkdf(suite: SupportedCipherSuite) -> &'static dyn Hkdf {
    match suite {
        SupportedCipherSuite::Tls13(s) => s.hkdf_provider,
        _ => unreachable!("TLS 1.3 suite"),
    }
}

/// RFC 5869 HKDF through `Tls13CipherSuite::hkdf_provider`, the code that
/// derives every TLS 1.3 traffic key. Asking for more than 255 × hash length
/// must fail.
#[test]
fn hkdf() {
    use wycheproof::hkdf::{TestName, TestSet};
    let sets = [
        (TestName::HkdfSha256, rustls_pq_rustcrypto::TLS13_AES_128_GCM_SHA256),
        (TestName::HkdfSha384, rustls_pq_rustcrypto::TLS13_AES_256_GCM_SHA384),
    ];
    for (name, suite) in sets {
        let h = tls13_hkdf(suite);
        let mut tally = Tally::new(format!("{name:?} (provider)"));
        for g in TestSet::load(name).unwrap().test_groups {
            for t in g.tests {
                // An empty salt means a hash-length zero salt (RFC 5869 §2.2);
                // HMAC pads keys with zeros, so passing it as given is the same.
                let prk = h.extract_from_secret(Some(&t.salt), &t.ikm);
                let mut okm = vec![0u8; t.size];
                match prk.expand_slice(&[&t.info], &mut okm) {
                    Ok(()) if okm[..] == t.okm[..] => {
                        tally.check(t.tc_id, &t.comment, t.result, true)
                    }
                    Ok(()) => tally.fail(t.tc_id, &t.comment, "wrong output"),
                    Err(_) => tally.check(t.tc_id, &t.comment, t.result, false),
                }
            }
        }
        tally.finish();
    }
}

mod aead {
    use super::*;
    use aes_gcm::aead::{AeadInOut, KeyInit, Nonce, Tag};
    use wycheproof::aead::{TestName, TestSet};

    /// Decrypts (must succeed exactly for valid vectors, give back the
    /// plaintext) and, for valid vectors, re-encrypts to the same bytes.
    fn one<A: KeyInit + AeadInOut>(tally: &mut Tally, t: &wycheproof::aead::Test) {
        let (Ok(a), Ok(nonce), Ok(tag)) = (
            A::new_from_slice(&t.key),
            Nonce::<A>::try_from(t.nonce.as_slice()),
            Tag::<A>::try_from(t.tag.as_slice()),
        ) else {
            tally.check(t.tc_id, &t.comment, t.result, false);
            return;
        };
        let mut buf = t.ct.to_vec();
        let opened = a
            .decrypt_inout_detached(&nonce, &t.aad, buf.as_mut_slice().into(), &tag)
            .is_ok();
        if opened && buf[..] != t.pt[..] {
            return tally.fail(t.tc_id, &t.comment, "decrypted to the wrong plaintext");
        }
        if t.result == TestResult::Valid {
            let mut out = t.pt.to_vec();
            let sealed = a.encrypt_inout_detached(&nonce, &t.aad, out.as_mut_slice().into());
            if !sealed.is_ok_and(|tg| tg[..] == t.tag[..] && out[..] == t.ct[..]) {
                return tally.fail(t.tc_id, &t.comment, "encryption differs from the vector");
            }
        }
        tally.check(t.tc_id, &t.comment, t.result, opened);
    }

    /// Only the shapes TLS uses: 96-bit nonce, 128-bit tag.
    fn tls_shape(g: &wycheproof::aead::TestGroup) -> bool {
        g.nonce_size == 96 && g.tag_size == 128
    }

    #[test]
    fn aes_gcm() {
        let mut t128 = Tally::new("AES-128-GCM");
        let mut t256 = Tally::new("AES-256-GCM");
        for g in TestSet::load(TestName::AesGcm).unwrap().test_groups {
            if !tls_shape(&g) {
                continue;
            }
            for t in &g.tests {
                match g.key_size {
                    128 => one::<aes_gcm::Aes128Gcm>(&mut t128, t),
                    256 => one::<aes_gcm::Aes256Gcm>(&mut t256, t),
                    _ => {} // AES-192 is not a TLS cipher suite
                }
            }
        }
        t128.finish();
        t256.finish();
    }

    #[test]
    fn chacha20_poly1305() {
        let mut tally = Tally::new("ChaCha20-Poly1305");
        for g in TestSet::load(TestName::ChaCha20Poly1305).unwrap().test_groups {
            if !tls_shape(&g) {
                continue;
            }
            for t in &g.tests {
                one::<chacha20poly1305::ChaCha20Poly1305>(&mut tally, t);
            }
        }
        tally.finish();
    }
}
