//! NIST's official ML-KEM-768 test vectors (FIPS 203), from the ACVP server
//! NIST uses to certify implementations (github.com/usnistgov/ACVP-Server,
//! commit recorded in tests/fixtures/acvp_mlkem768.json, groups copied
//! unmodified). Run on the ml-kem crate this provider's X25519MLKEM768 uses;
//! the key checks also go through the provider itself.

use ml_kem::array::Array;
use ml_kem::{B32, Decapsulate, DecapsulationKey768, EncapsulationKey768, KeyExport};
use rustls::NamedGroup;
use serde_json::Value;

const ACVP: &str = include_str!("fixtures/acvp_mlkem768.json");

fn hex(s: &Value) -> Vec<u8> {
    let s = s.as_str().expect("hex string");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn groups(kind: &str, function: Option<&str>) -> Vec<Value> {
    let all: Value = serde_json::from_str(ACVP).unwrap();
    let gs: Vec<Value> = all[kind]
        .as_array()
        .unwrap()
        .iter()
        .filter(|g| function.is_none_or(|f| g["function"] == f))
        .flat_map(|g| g["tests"].as_array().unwrap().clone())
        .collect();
    assert!(!gs.is_empty(), "no {kind} {function:?} vectors");
    gs
}

fn tc(t: &Value) -> u64 {
    t["tcId"].as_u64().unwrap()
}

/// ML-KEM.KeyGen(d, z) gives NIST's encapsulation key.
#[test]
fn keygen() {
    let tests = groups("keyGen", None);
    for t in &tests {
        let mut seed = hex(&t["d"]);
        seed.extend(hex(&t["z"]));
        let dk = DecapsulationKey768::from_seed(Array::try_from(seed.as_slice()).unwrap());
        assert_eq!(dk.encapsulation_key().to_bytes().as_slice(), hex(&t["ek"]), "tcId {}", tc(t));
    }
    println!("NIST ML-KEM-768 keyGen: {} vectors passed", tests.len());
}

/// ML-KEM.Encaps with NIST's randomness m gives NIST's ciphertext and key.
#[test]
fn encapsulation() {
    let tests = groups("encapDecap", Some("encapsulation"));
    for t in &tests {
        let ek = EncapsulationKey768::new(&Array::try_from(hex(&t["ek"]).as_slice()).unwrap())
            .expect("valid key");
        let m: B32 = Array::try_from(hex(&t["m"]).as_slice()).unwrap();
        let (c, k) = ek.encapsulate_deterministic(&m);
        assert_eq!(c.as_slice(), hex(&t["c"]), "tcId {} ciphertext", tc(t));
        assert_eq!(k.as_slice(), hex(&t["k"]), "tcId {} shared key", tc(t));
    }
    println!("NIST ML-KEM-768 encapsulation: {} vectors passed", tests.len());
}

/// ML-KEM.Decaps gives NIST's key, including the implicit-rejection key for
/// a modified ciphertext.
#[test]
#[allow(deprecated)] // NIST gives the expanded key form; from_expanded reads it
fn decapsulation() {
    let tests = groups("encapDecap", Some("decapsulation"));
    for t in &tests {
        let dk = DecapsulationKey768::from_expanded(
            &Array::try_from(hex(&t["dk"]).as_slice()).unwrap(),
        )
        .expect("valid decapsulation key");
        let k = dk.decapsulate_slice(&hex(&t["c"])).expect("right length");
        assert_eq!(k.as_slice(), hex(&t["k"]), "tcId {} ({})", tc(t), t["reason"]);
    }
    println!("NIST ML-KEM-768 decapsulation: {} vectors passed", tests.len());
}

/// FIPS 203 §7.2 encapsulation-key check (every coefficient < q): bad keys
/// refused by ml-kem AND by the provider when sent as a client key share.
#[test]
fn encapsulation_key_check() {
    let hybrid = rustls_pq_rustcrypto::provider()
        .kx_groups
        .iter()
        .copied()
        .find(|g| g.name() == NamedGroup::X25519MLKEM768)
        .unwrap();
    let tests = groups("encapDecap", Some("encapsulationKeyCheck"));
    for t in &tests {
        let want = t["testPassed"].as_bool().unwrap();
        let ek = hex(&t["ek"]);
        let ok = Array::try_from(ek.as_slice())
            .ok()
            .is_some_and(|a| EncapsulationKey768::new(&a).is_ok());
        assert_eq!(ok, want, "tcId {} ({}) in ml-kem", tc(t), t["reason"]);
        let mut share = ek;
        share.extend_from_slice(&{
            let mut b = [0u8; 32];
            b[0] = 9; // X25519 base point: a valid peer key
            b
        });
        let served = hybrid.start_and_complete(&share).is_ok();
        assert_eq!(served, want, "tcId {} ({}) in the provider", tc(t), t["reason"]);
    }
    println!("NIST ML-KEM-768 encapsulationKeyCheck: {} vectors passed", tests.len());
}

/// FIPS 203 §7.3 decapsulation-key check (the stored H(ek) must match).
#[test]
#[allow(deprecated)]
fn decapsulation_key_check() {
    let tests = groups("encapDecap", Some("decapsulationKeyCheck"));
    for t in &tests {
        let want = t["testPassed"].as_bool().unwrap();
        let ok = Array::try_from(hex(&t["dk"]).as_slice())
            .ok()
            .is_some_and(|a| DecapsulationKey768::from_expanded(&a).is_ok());
        assert_eq!(ok, want, "tcId {} ({})", tc(t), t["reason"]);
    }
    println!("NIST ML-KEM-768 decapsulationKeyCheck: {} vectors passed", tests.len());
}
