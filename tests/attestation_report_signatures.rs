//! Report signatures and verified hardware evidence are independent.
use trajectdb::model::ids::SpanId;
use trajectdb::security::compliance::verify_compliance_bundle;
use trajectdb::security::tee_attestation::{TeeAttestationBundle, TeePlatform};
use trajectdb::TrajectDb;

#[test]
fn attached_evidence_requires_verification() -> trajectdb::Result<()> {
    let root = std::env::temp_dir().join(format!("report-{}", SpanId::new_random().to_hex()));
    let db = TrajectDb::open_path(&root)?;
    let vk = db.attestation_verifying_key()?;
    let quote = TeeAttestationBundle::new(
        TeePlatform::IntelTdx,
        b"synthetic-tdx-quote-v111-http".to_vec(),
        vk.to_bytes(),
        b"n".to_vec(),
    );
    db.set_tee_attestation_bundle(Some(quote));
    let policy = trajectdb::security::tee_attestation::TeeMeasurementPolicy::default();
    assert!(matches!(
        db.verify_compliance_with_tee(&policy, b"n"),
        Err(trajectdb::DbError::InvalidArgument(msg)) if msg.contains("pinned platform public key")
    ));
    let report = db.verify_compliance()?;
    assert!(verify_compliance_bundle(&report, &vk)?);
    let attached = db.tee_attestation_bundle().is_some();
    db.set_tee_attestation_bundle(None);
    assert!(matches!(
        db.verify_compliance_with_tee(&policy, b"n"),
        Err(trajectdb::DbError::InvalidArgument(msg)) if msg.contains("hardware evidence is required")
    ));
    let cleared = db.verify_compliance()?;
    drop(db);
    std::fs::remove_dir_all(root)?;
    assert!(attached);
    assert!(!cleared.security_posture.tee_attestation_verified);
    assert!(!report.security_posture.tee_attestation_verified);
    Ok(())
}
