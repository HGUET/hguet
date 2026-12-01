//! Independent RFC 8032 known-answer verification and strict negative cases.
use ed25519_dalek::{Signature, VerifyingKey};

fn hex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
}

#[test]
fn rfc8032_empty_message_and_strict_rejections() {
    // RFC 8032 section 7.1, TEST 1. Public verification data only.
    let key = hex::<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let sig = hex::<64>(concat!(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    ));
    let verifying = VerifyingKey::from_bytes(&key).unwrap();
    assert!(!verifying.is_weak());
    assert!(verifying
        .verify_strict(b"", &Signature::from_bytes(&sig))
        .is_ok());
    assert!(verifying
        .verify_strict(b"x", &Signature::from_bytes(&sig))
        .is_err());

    let mut changed = sig;
    changed[0] ^= 1;
    assert!(verifying
        .verify_strict(b"", &Signature::from_bytes(&changed))
        .is_err());

    // A noncanonical scalar must never pass strict verification.
    changed = sig;
    changed[32..].fill(0xff);
    assert!(verifying
        .verify_strict(b"", &Signature::from_bytes(&changed))
        .is_err());

    // Identity point is weak and cannot be accepted by HGUET.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let weak = VerifyingKey::from_bytes(&identity).unwrap();
    assert!(weak.is_weak());
    assert!(weak
        .verify_strict(b"", &Signature::from_bytes(&sig))
        .is_err());
}
