//! JJIR STANDBY (2026-12-06): ML-DSA (FIPS 204) signature verification for
//! certificates and TLS 1.3 handshakes (RFC 9881 for X.509,
//! draft-ietf-tls-mldsa for TLS, SignatureScheme 0x0904-0x0906).
//!
//! OFF by default: only `standby::provider_with` with `mldsa_certs: true` (or
//! the env switch RUSTLS_PQ_MLDSA_CERTS=1) puts these into the provider.
//! Both standards use "pure" ML-DSA with an empty context string.

use core::fmt::Debug;
use core::marker::PhantomData;

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use pki_types::alg_id;
use pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm};

struct MlDsaVerify<P> {
    alg: AlgorithmIdentifier,
    _p: PhantomData<P>,
}

impl<P> Debug for MlDsaVerify<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MlDsaVerify")
            .field("alg", &self.alg)
            .finish()
    }
}

impl<P: MlDsaParams + Send + Sync> SignatureVerificationAlgorithm for MlDsaVerify<P> {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.alg
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.alg
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        // Exact lengths only: a wrong size is refused before any parsing.
        let pk = EncodedVerifyingKey::<P>::try_from(public_key).map_err(|_| InvalidSignature)?;
        let sig = EncodedSignature::<P>::try_from(signature).map_err(|_| InvalidSignature)?;
        let sig = ml_dsa::Signature::<P>::decode(&sig).ok_or(InvalidSignature)?;
        let vk = ml_dsa::VerifyingKey::<P>::decode(&pk);
        if vk.verify_with_context(message, &[], &sig) {
            Ok(())
        } else {
            Err(InvalidSignature)
        }
    }
}

pub const ML_DSA_44: &dyn SignatureVerificationAlgorithm = &MlDsaVerify::<MlDsa44> {
    alg: alg_id::ML_DSA_44,
    _p: PhantomData,
};
pub const ML_DSA_65: &dyn SignatureVerificationAlgorithm = &MlDsaVerify::<MlDsa65> {
    alg: alg_id::ML_DSA_65,
    _p: PhantomData,
};
pub const ML_DSA_87: &dyn SignatureVerificationAlgorithm = &MlDsaVerify::<MlDsa87> {
    alg: alg_id::ML_DSA_87,
    _p: PhantomData,
};
