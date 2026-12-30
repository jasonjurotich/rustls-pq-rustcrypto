//! ML-DSA-44/65/87 (FIPS 204) signing keys for TLS 1.3 handshakes: the other
//! half of verify/mldsa.rs (RFC 9881 for keys, draft-ietf-tls-mldsa for TLS).
//!
//! Loading such a key is the opt-in: it signs only for a peer that offers the
//! scheme (with this crate: the `mldsa_certs` standby switch on), and nothing
//! changes for classical keys. TLS 1.2 has no name for ML-DSA: never used there.
//! Signing is the randomized ("hedged") variant FIPS 204 recommends, "pure"
//! ML-DSA with an empty context string.

#[cfg(feature = "alloc")]
use alloc::{boxed::Box, format, string::String, sync::Arc, vec::Vec};
use core::fmt;

use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, Seed};
use pkcs8::der::asn1::OctetStringRef;
use pkcs8::der::{self, Decode, Reader, SliceReader};
use pkcs8::spki::AssociatedAlgorithmIdentifier;
use pkcs8::PrivateKeyInfoRef;
use pki_types::{alg_id, PrivateKeyDer, SubjectPublicKeyInfoDer};
use rustls::sign::{public_key_to_spki, Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};

/// What a PKCS#8 file holds for ML-DSA (RFC 9881 §6): the 32-byte seed, and
/// the expanded key when the file carries both (OpenSSL's default).
/// The expanded key alone is refused: it cannot be checked, and FIPS 204
/// implementations are free to panic on a malformed one.
fn parts(key: &[u8]) -> der::Result<(&[u8], Option<&[u8]>)> {
    // seed [0] OCTET STRING (SIZE (32))
    if let [0x80, 0x20, seed @ ..] = key {
        if seed.len() == 32 {
            return Ok((seed, None));
        }
    }
    // both SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
    let mut r = SliceReader::new(key)?;
    let (seed, expanded) = r.sequence(|r| {
        let seed = <&OctetStringRef>::decode(r)?;
        Ok::<_, der::Error>((seed, <&OctetStringRef>::decode(r)?))
    })?;
    r.finish()?;
    Ok((seed.as_bytes(), Some(expanded.as_bytes())))
}

macro_rules! level {
    ($name:ident, $p:ty, $scheme:expr, $alg:expr, $doc:expr) => {
        #[doc = $doc]
        /// The seed and the expanded key are wiped when the last copy is
        /// dropped (feature `zeroize`).
        #[derive(Clone)]
        pub struct $name(Arc<ml_dsa::SigningKey<$p>>);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }

        impl $name {
            /// The key of this 32-byte seed (FIPS 204 xi): the whole private
            /// key. It must come from a cryptographic random generator.
            ///
            /// # Errors
            ///
            /// Returns an error if the seed is not 32 bytes long.
            pub fn from_seed(seed: &[u8]) -> Result<Self, Error> {
                #[cfg_attr(not(feature = "zeroize"), allow(unused_mut))]
                let mut xi = Seed::try_from(seed)
                    .map_err(|_| Error::General("ML-DSA seed: 32 bytes required".into()))?;
                let key = ml_dsa::SigningKey::from_seed(&xi);
                #[cfg(feature = "zeroize")]
                zeroize::Zeroize::zeroize(&mut xi);
                Ok(Self(Arc::new(key)))
            }

            /// SubjectPublicKeyInfo (DER), as in a certificate or a raw public key.
            pub fn public_key_der(&self) -> SubjectPublicKeyInfoDer<'static> {
                public_key_to_spki(&$alg, self.0.expanded_key().verifying_key().encode())
            }

            fn from_pkcs8(der: &[u8]) -> Result<Self, String> {
                let info = PrivateKeyInfoRef::try_from(der).map_err(|e| format!("{e}"))?;
                if info.algorithm != <$p>::ALGORITHM_IDENTIFIER {
                    return Err("another algorithm".into());
                }
                let (seed, expanded) =
                    parts(info.private_key.as_bytes()).map_err(|e| format!("no seed: {e}"))?;
                let key = Self::from_seed(seed).map_err(|e| format!("{e}"))?;
                if let Some(expanded) = expanded {
                    // RFC 9881 §8.2: both present, both must be the same key.
                    #[allow(deprecated)] // the only way to compare; never loaded from it
                    #[cfg_attr(not(feature = "zeroize"), allow(unused_mut))]
                    let mut ours = key.0.expanded_key().to_expanded();
                    let same = ours.as_slice() == expanded;
                    #[cfg(feature = "zeroize")]
                    zeroize::Zeroize::zeroize(&mut ours);
                    if !same {
                        return Err("the seed and the expanded key differ".into());
                    }
                }
                Ok(key)
            }
        }

        impl TryFrom<&PrivateKeyDer<'_>> for $name {
            type Error = Error;

            fn try_from(value: &PrivateKeyDer<'_>) -> Result<Self, Error> {
                match value {
                    PrivateKeyDer::Pkcs8(der) => Self::from_pkcs8(der.secret_pkcs8_der()),
                    _ => Err("only PKCS#8 is defined for it".into()),
                }
                .map_err(|e| Error::General(format!(concat!(stringify!($name), ": {}"), e)))
            }
        }

        impl Signer for $name {
            fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
                self.0
                    .expanded_key()
                    .sign_randomized(message, &[], &mut getrandom::SysRng)
                    .map(|sig| sig.encode().to_vec())
                    .map_err(|_| Error::General("signing failed".into()))
            }

            fn scheme(&self) -> SignatureScheme {
                $scheme
            }
        }

        impl SigningKey for $name {
            fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
                offered
                    .contains(&$scheme)
                    .then(|| Box::new(self.clone()) as _)
            }

            /// Only TLS 1.2 asks, which has no name for it; as rustls's own
            /// ML-DSA keys answer.
            fn algorithm(&self) -> SignatureAlgorithm {
                SignatureAlgorithm::Unknown(0)
            }

            fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
                Some(self.public_key_der())
            }
        }
    };
}

level!(
    MlDsa44SigningKey,
    MlDsa44,
    SignatureScheme::ML_DSA_44,
    alg_id::ML_DSA_44,
    "ML-DSA-44 signing key (NIST security category 2)."
);
level!(
    MlDsa65SigningKey,
    MlDsa65,
    SignatureScheme::ML_DSA_65,
    alg_id::ML_DSA_65,
    "ML-DSA-65 signing key (NIST security category 3)."
);
level!(
    MlDsa87SigningKey,
    MlDsa87,
    SignatureScheme::ML_DSA_87,
    alg_id::ML_DSA_87,
    "ML-DSA-87 signing key (NIST security category 5, the strongest)."
);

#[cfg(kani)]
mod proofs;
