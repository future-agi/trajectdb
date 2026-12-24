//! Ordinary local queries through the public federated router. Every physical
//! source in the fixture has the same declared project and reader policy.
use std::{fs, path::PathBuf, sync::Arc};
use trajectdb::{
    Result, Span, SpanId, TraceId, TrajectDb,
    cluster::geo_replication::{
        FederatedGeoReadRouter, FederatedReadRequest, GeoResidencyPolicy, GeoResidencyRegistry,
        RegionId,
    },
    codec::json::JsonValue,
};

struct DataDir(PathBuf);

impl Drop for DataDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn router_reads_the_named_source_beside_a_same_name_cte() -> Result<()> {
    let dir =
        DataDir(std::env::temp_dir().join(format!("tra209_{}", SpanId::new_random().to_hex())));
    let db = Arc::new(TrajectDb::open_path(&dir.0)?);
    let region = RegionId::new("eu-west-1")?;
    let registry = Arc::new(GeoResidencyRegistry::new());
    registry.upsert_policy(GeoResidencyPolicy::strict_pinned(
        "reporting",
        region.clone(),
        vec![region.clone()],
    )?)?;
    let router = FederatedGeoReadRouter::new(registry);
    router.register_local_db(region.clone(), Arc::clone(&db))?;
    for sql in [
        "CREATE DATABASE analytics",
        "CREATE TABLE analytics.daily_rollups (project_id String, label String) ENGINE=MergeTree ORDER BY project_id",
        "INSERT INTO analytics.daily_rollups VALUES ('reporting', 'table row')",
        "CREATE ROLE report_reader",
        "GRANT SELECT ON spans TO report_reader",
        "GRANT SELECT ON analytics.daily_rollups TO report_reader",
        "CREATE POLICY spans_reader ON spans FOR report_reader USING (project_id = 'reporting')",
        "CREATE POLICY reports_reader ON analytics.daily_rollups FOR report_reader USING (project_id = 'reporting')",
    ] {
        db.query(sql)?;
    }
    db.ingest_spans(vec![Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "span row".into(),
        start_ns: 1_797_069_600_000_000_000,
        end_ns: 1_797_069_600_000_001_000,
        attributes: [("project_id".into(), JsonValue::String("reporting".into()))].into(),
        ..Span::default()
    }])?;

    let read = |sql: &str| -> Result<Vec<Vec<JsonValue>>> {
        let request = FederatedReadRequest::local_read("reporting", sql, region.clone())
            .with_role("report_reader");
        let response = router.execute(&request)?;
        assert!(response.local_one_hop && !response.cross_region_egress);
        assert!(!response.partial && response.failed_regions.is_empty());
        assert_eq!(response.succeeded_regions, vec![region.clone()]);
        Ok(response.result.rows)
    };
    let spans = vec![vec![JsonValue::String("span row".into())]];
    let table = vec![vec![JsonValue::String("table row".into())]];
    assert_eq!(read("SELECT name FROM spans")?, spans);
    assert_eq!(read("SELECT label FROM analytics.daily_rollups")?, table);
    let cte = "WITH daily_rollups AS (SELECT project_id, name AS label FROM spans)";
    assert_eq!(
        read(&format!("{cte} SELECT label FROM daily_rollups"))?,
        spans
    );
    assert_eq!(
        read(&format!("{cte} SELECT label FROM analytics.daily_rollups"))?,
        table
    );
    assert_eq!(
        read(&format!(
            "{cte} SELECT a.label AS lhs, b.label AS rhs FROM daily_rollups a JOIN analytics.daily_rollups b ON a.project_id = b.project_id"
        ))?,
        vec![vec![
            JsonValue::String("span row".into()),
            JsonValue::String("table row".into())
        ]]
    );
    assert_eq!(read("SELECT 1 AS n")?, vec![vec![JsonValue::Int(1)]]);
    Ok(())
}
