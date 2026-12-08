#![no_main]
use libfuzzer_sys::fuzz_target;

use trajectdb::security::tee_attestation::{
    verify_tee_attestation, SevSnpReportV2, TdxQuoteV4, TeeAttestationBundle, TeeMeasurementPolicy,
};

fuzz_target!(|data: &[u8]| {
    let dummy_p256_pub = [0x42u8; 64];
    let dummy_p384_pub = [0x24u8; 96];

    // 1. Intel TDX DCAP Quote v4 binary parser & ECDSA-P256 / QE report chain verification
    if let Ok(quote) = TdxQuoteV4::parse(data) {
        let _ = quote.is_debug_enabled();
        let _ = quote.verify_ecdsa_p256();
        let _ = quote.verify_qe_report_chain(&dummy_p256_pub);
        let reencoded = quote.encode();
        let _ = TdxQuoteV4::parse(&reencoded);
    }

    // 2. AMD SEV-SNP Report v2 binary parser & ECDSA-P384 VCEK signature verification
    if let Ok(report) = SevSnpReportV2::parse(data) {
        let _ = report.is_debug_enabled();
        let _ = report.is_smt_allowed();
        let _ = report.is_migrate_ma_allowed();
        let _ = report.verify_ecdsa_p384(&dummy_p384_pub);
        let reencoded = report.encode();
        let _ = SevSnpReportV2::parse(&reencoded);
    }

    // 3. Full JSON TeeAttestationBundle parser & strict measurement policy evaluator
    if let Ok(s) = std::str::from_utf8(data)
        && let Ok(bundle) = TeeAttestationBundle::from_json_str(s)
    {
        let policy = TeeMeasurementPolicy::strict();
        let _ = verify_tee_attestation(
            &bundle,
            &policy,
            &bundle.cluster_attestation_pubkey,
            &bundle.nonce,
        );
    }
});
