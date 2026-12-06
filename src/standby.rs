//! JJIR STANDBY switches (2026-12-06): post-quantum options that are built in
//! but OFF, so the day one is needed it is a switch, not a release.
//!
//! - `mldsa_certs`: also accept ML-DSA-44/65/87 certificates and handshake
//!   signatures (verify/mldsa.rs). Turn on when a server you talk to moves to
//!   ML-DSA certificates.
//! - `mlkem_only`: offer ML-KEM-1024 first, then the X25519MLKEM768 hybrid,
//!   and NO classical-only group (mlkem.rs). Turn on if classical key
//!   exchange is reported broken. TLS 1.3 only; a peer without ML-KEM fails.
//!
//! Default (both off) is byte-for-byte the provider of 0.1.2: X25519MLKEM768
//! first, classical fallbacks, classical certificates.
//!
//! Two ways to flip:
//! - in code: `provider_with(Standby { mldsa_certs: true, ..Standby::OFF })`;
//! - without a rebuild (std only): set `RUSTLS_PQ_MLDSA_CERTS=1` and/or
//!   `RUSTLS_PQ_MLKEM_ONLY=1` in the environment; `provider()` reads them.

#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use rustls::crypto::{CryptoProvider, SupportedKxGroup};

/// Standby post-quantum switches. All off = the normal provider.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Standby {
    pub mldsa_certs: bool,
    pub mlkem_only: bool,
}

/// Env switch for ML-DSA certificates.
pub const ENV_MLDSA_CERTS: &str = "RUSTLS_PQ_MLDSA_CERTS";
/// Env switch for ML-KEM-only key exchange.
pub const ENV_MLKEM_ONLY: &str = "RUSTLS_PQ_MLKEM_ONLY";

impl Standby {
    /// Both switches off.
    pub const OFF: Self = Self {
        mldsa_certs: false,
        mlkem_only: false,
    };

    /// Reads the env switches ("1", "true", "on", "yes", any case = on).
    /// Without `std` there is no environment, so everything stays off.
    pub fn from_env() -> Self {
        #[cfg(feature = "std")]
        {
            Self {
                mldsa_certs: env_on(ENV_MLDSA_CERTS),
                mlkem_only: env_on(ENV_MLKEM_ONLY),
            }
        }
        #[cfg(not(feature = "std"))]
        {
            Self::OFF
        }
    }
}

#[cfg(feature = "std")]
fn env_on(name: &str) -> bool {
    std::env::var(name)
        .map(|v| {
            let v = v.trim();
            ["1", "true", "on", "yes"]
                .iter()
                .any(|on| v.eq_ignore_ascii_case(on))
        })
        .unwrap_or(false)
}

/// Key exchange groups for the "ML-KEM only" switch: no classical-only group.
pub const MLKEM_ONLY_KX_GROUPS: &[&dyn SupportedKxGroup] =
    &[&crate::mlkem::MlKem1024Kx, &crate::pq::X25519MlKem768];

/// The provider with the given standby switches.
pub fn provider_with(s: Standby) -> CryptoProvider {
    let mut p = crate::base_provider();
    if s.mldsa_certs {
        p.signature_verification_algorithms = crate::verify::ALGORITHMS_WITH_MLDSA;
    }
    if s.mlkem_only {
        p.kx_groups = Vec::from(MLKEM_ONLY_KX_GROUPS);
    }
    p
}
