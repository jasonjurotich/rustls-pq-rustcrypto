//! JJIR STANDBY (2026-12-06): pure ML-KEM-1024 key exchange (FIPS 203,
//! draft-ietf-tls-mlkem, IANA NamedGroup MLKEM1024 = 0x0202).
//!
//! OFF by default. Only the "ML-KEM only" switch (standby.rs) uses it. That
//! mode is for the day classical key exchange (X25519 / P-256 / P-384) is
//! reported broken: the provider then offers ML-KEM-1024 first and the
//! X25519MLKEM768 hybrid second, and nothing classical-only, so no
//! connection can fall back to a key exchange a quantum computer could break.
//!
//! Wire layout: client share = encapsulation key (1568 B), server share =
//! ciphertext (1568 B), shared secret = the 32-byte ML-KEM secret. TLS 1.3 only.

#[cfg(feature = "alloc")]
use alloc::{boxed::Box, vec::Vec};

use ml_kem::{
    Decapsulate, DecapsulationKey1024, Encapsulate, EncapsulationKey1024, Kem, KeyExport, MlKem1024,
};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

const EK_LEN: usize = 1568;
const CT_LEN: usize = 1568;

fn bad_share() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

#[derive(Debug)]
pub struct MlKem1024Kx;

impl SupportedKxGroup for MlKem1024Kx {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let (dk, ek): (DecapsulationKey1024, EncapsulationKey1024) = MlKem1024::generate_keypair();
        let share: Vec<u8> = AsRef::<[u8]>::as_ref(&ek.to_bytes()).to_vec();
        Ok(Box::new(Active { dk, share }))
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if peer.len() != EK_LEN {
            return Err(bad_share());
        }
        let ek_arr = ml_kem::array::Array::try_from(peer).map_err(|_| bad_share())?;
        let ek = EncapsulationKey1024::new(&ek_arr).map_err(|_| bad_share())?;
        let (ct, mut ss) = ek.encapsulate();
        let secret = SharedSecret::from(ss.as_ref() as &[u8]);
        crate::pq::wipe(ss.as_mut());
        Ok(CompletedKeyExchange {
            group: NamedGroup::MLKEM1024,
            pub_key: AsRef::<[u8]>::as_ref(&ct).to_vec(),
            secret,
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::MLKEM1024
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Active {
    dk: DecapsulationKey1024,
    share: Vec<u8>,
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        if peer.len() != CT_LEN {
            return Err(bad_share());
        }
        let mut ss = self.dk.decapsulate_slice(peer).map_err(|_| bad_share())?;
        let secret = SharedSecret::from(ss.as_ref() as &[u8]);
        crate::pq::wipe(ss.as_mut());
        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::MLKEM1024
    }
}
