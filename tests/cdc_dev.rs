#[path = "support/pg_mirror_live.rs"]
mod pg_mirror_live;
#[path = "support/postgres.rs"]
mod postgres_fixture;
#[path = "support/require.rs"]
mod require;
#[path = "e2e_cdc_live_keys_and_schema_history.rs"]
mod e2e_cdc_live_keys_and_schema_history;
#[path = "e2e_cdc_live_start_checks.rs"]
mod e2e_cdc_live_start_checks;
#[path = "e2e_cdc_live_table_copies.rs"]
mod e2e_cdc_live_table_copies;
#[path = "e2e_cdc_live_partitions.rs"]
mod e2e_cdc_live_partitions;
#[path = "e2e_cdc_live_replay.rs"]
mod e2e_cdc_live_replay;
#[path = "e2e_cdc_live_oversize_rows.rs"]
mod e2e_cdc_live_oversize_rows;
