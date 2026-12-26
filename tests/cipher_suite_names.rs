//! Public suite names and the default key-ring envelope contract.
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use trajectdb::crypto::aead::{CipherSuite, KeyRing};

#[test]
fn fips_is_not_a_supported_suite_or_key_ring_setting() {
    let spec = |suite: &str| {
        format!(
            r#"{{"active_kid":1,"cipher_suite":"{suite}","keys":{{"1":"{}"}}}}"#,
            "11".repeat(32)
        )
    };
    for name in ["AES256_GCM", "AES-256-GCM", "AES256GCM"] {
        assert_eq!(
            KeyRing::parse_spec(&spec(name)).unwrap().cipher_suite(),
            CipherSuite::Aes256Gcm
        );
    }
    for name in ["FIPS", "fips", " Fips "] {
        assert!(CipherSuite::parse(name).is_err());
        assert!(KeyRing::parse_spec(&spec(name)).is_err());
    }
}

#[test]
fn default_writer_uses_tae2_hkdf_sha256() {
    // Reproduce the writer output independently with a synthetic fixture and
    // its generated nonce. Checking just the TAE2 label would miss KDF drift.
    let fixture = [0x11; 32];
    let output = KeyRing::new(1, fixture).encrypt(b"demo", b"sample").unwrap();
    assert_eq!(&output[..4], b"TAE2");
    let nonce = &output[8..20];
    let mut derived = [0; 32];
    Hkdf::<Sha256>::new(Some(nonce), &fixture)
        .expand(b"trajectdb-tae2-aes256gcm", &mut derived)
        .unwrap();
    let expected = Aes256Gcm::new_from_slice(&derived)
        .unwrap()
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: b"sample",
                aad: &[&output[..8], b"demo"].concat(),
            },
        )
        .unwrap();
    assert_eq!(expected, output[20..]);
}
