use trajectdb::codec::base64::hex_encode;
use trajectdb::crypto::proofs::HybridPqSigningKey;
use trajectdb::security::compliance::{
    ComplianceEvidenceBundle, DOMAIN_COMPLIANCE_EVIDENCE, SecurityPostureSnapshot,
    generate_compliance_evidence_bundle, verify_compliance_bundle_json,
};

#[test]
fn new_signed_evidence_omits_unmeasured_external_crypto_cves() {
    let key = HybridPqSigningKey::from_master_seed(&[23; 32]);
    let bundle =
        generate_compliance_evidence_bundle(SecurityPostureSnapshot::default(), &key).unwrap();
    let json = bundle.to_json();
    assert!(verify_compliance_bundle_json(&json, key.verifying_key()).unwrap());
    let payload = bundle.canonical_payload_json_value();
    assert!(payload.get("crypto_self_test").is_some());
    assert!(payload.get("external_crypto_cves").is_none());
    assert!(bundle.to_json_value().get("external_crypto_cves").is_none());

    let with_retired_field = json.replacen('{', r#"{"external_crypto_cves":0,"#, 1);
    assert!(ComplianceEvidenceBundle::from_json(&with_retired_field).is_err());
}

#[test]
fn historical_evidence_preserves_original_signed_count() {
    let key = HybridPqSigningKey::from_master_seed(&[24; 32]);
    let current =
        generate_compliance_evidence_bundle(SecurityPostureSnapshot::default(), &key).unwrap();
    let legacy_json = current
        .to_json()
        .replace("tdb-compliance-evidence-v2", "tdb-compliance-evidence-v1")
        .replacen('{', r#"{"external_crypto_cves":7,"#, 1);
    let mut archived = ComplianceEvidenceBundle::from_json(&legacy_json).unwrap();
    let digest = archived.compute_canonical_digest();
    archived.bundle_digest = hex_encode(&digest);
    archived.signature = key.sign(DOMAIN_COMPLIANCE_EVIDENCE, &digest).unwrap();
    let json = archived.to_json();
    assert!(verify_compliance_bundle_json(&json, key.verifying_key()).unwrap());
    let edited = json.replace(r#""external_crypto_cves":7"#, r#""external_crypto_cves":0"#);
    assert_ne!(edited, json);
    assert!(!verify_compliance_bundle_json(&edited, key.verifying_key()).unwrap());
}
