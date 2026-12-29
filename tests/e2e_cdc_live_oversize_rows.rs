//! Live-PostgreSQL tests: rows that are too large for the destination, and changes that are too
//! large for one replication message.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use trajectdb::codec::json::JsonValue;
use trajectdb::error::DbError;
use trajectdb::server::http::spawn_server;
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::streaming::pg_cdc::{
    PgCdcErrorPolicy, PgCdcSink, PgMirrorConfig, RemoteHttpTrajectDbSink,
};
use trajectdb::streaming::NetworkEndpointPolicy;

use crate::pg_mirror_live::{wait_until, Fixture, HookedSink, Mirror, SinkCall};

/// Largest row and largest batch the test destination accepts, in bytes of text.
const ROW_LIMIT: usize = 10_000;
const BATCH_LIMIT: usize = 20_000;

/// The embedded destination with small size limits. Also returns how many inserts it refused.
fn small_sink(fx: &Fixture) -> (Arc<dyn PgCdcSink>, Arc<AtomicUsize>) {
    let refused = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&refused);
    let text = |row: &CustomRow| -> usize {
        row.values().map(|v| v.as_str().map_or(8, str::len)).sum()
    };
    let sink = HookedSink::wrap(fx.sink(), move |call| {
        if let SinkCall::Insert(table, rows) = call
            && (rows.iter().map(text).sum::<usize>() > BATCH_LIMIT
                || rows.iter().any(|row| text(row) > ROW_LIMIT))
        {
            count.fetch_add(1, Ordering::SeqCst);
            return Err(DbError::PayloadTooLarge(format!("insert into '{table}' is too large")));
        }
        Ok(())
    });
    (sink, refused)
}

fn dead_letter(mut cfg: PgMirrorConfig) -> PgMirrorConfig {
    cfg.error_policy = PgCdcErrorPolicy::DeadLetter { table_name: "dlq".into() };
    cfg
}

/// Errors in the dead-letter table, in the order of their position.
fn recorded(fx: &Fixture) -> Vec<String> {
    let Ok(res) = fx.db.query("SELECT lsn, source_table, op, error FROM dlq") else {
        return Vec::new();
    };
    let text = |v: &JsonValue| v.as_str().unwrap_or_default().to_string();
    let mut rows: Vec<Vec<String>> =
        res.rows.iter().map(|r| r.iter().map(text).collect()).collect();
    // Positions are hexadecimal numbers without leading zeros.
    rows.sort_by_key(|r| (r[0].len(), r.clone()));
    rows.into_iter().map(|r| r[1..].join(" ")).collect()
}

const DOCS: &str = "CREATE TABLE docs(id int PRIMARY KEY, status text, body text); \
                    ALTER TABLE docs ALTER body SET STORAGE EXTERNAL; \
                    CREATE TABLE other(id int PRIMARY KEY)";

/// Rows the destination refuses go to the dead-letter table one by one, and everything else is
/// applied. The mirror does not keep an outdated version of such a row, because a later update
/// would bring back its old text.
#[test]
fn rows_the_destination_refuses_are_recorded() {
    for spill_threshold in [None, Some(1)] {
        let Some(fx) = Fixture::start("refused") else {
            return;
        };
        fx.each(&[
            DOCS,
            "INSERT INTO docs SELECT g, 'new', repeat('a', 3000) FROM generate_series(1, 5) g",
            "CREATE PUBLICATION p FOR TABLE docs, other",
        ]);
        let mut cfg = dead_letter(fx.config("s", "p"));
        cfg.flush_interval = Duration::from_secs(20);
        cfg.tx_spill_threshold_bytes = spill_threshold;
        fx.mirror(cfg.clone()).stop().unwrap();

        // The mirror gets all of this at once.
        fx.each(&[
            // Two rows of one transaction that are too large, and one that became small again.
            "BEGIN; UPDATE docs SET body = repeat('b', 20000) WHERE id IN (1, 2, 3); \
             UPDATE docs SET body = repeat('c', 3000) WHERE id = 3; COMMIT",
            // Keeps the large text.
            "UPDATE docs SET status = 'later' WHERE id = 1",
            // Many rows that are only too large together.
            "INSERT INTO docs SELECT g, 'new', repeat('d', 3000) FROM generate_series(11, 40) g",
            "INSERT INTO other VALUES (1)",
        ]);
        let (sink, refused) = small_sink(&fx);
        let mirror = Mirror::start(cfg, sink);
        wait_until("the refused rows to be recorded", || recorded(&fx).len() == 3);
        let rows = "id, status, substring(body, 1, 1)";
        let mut want = vec!["3|new|c".to_string(), "4|new|a".into(), "5|new|a".into()];
        want.extend((11..=40).map(|id| format!("{id}|new|d")));
        let want: Vec<&str> = want.iter().map(String::as_str).collect();
        fx.wait_live("docs", rows, &want);
        fx.wait_live("other", "id", &["1"]);
        let dlq = recorded(&fx);
        assert_eq!(dlq.len(), 3, "{dlq:?}");
        for (error, id) in dlq.iter().zip([1, 2, 1]) {
            assert!(error.starts_with("public.docs UPSERT"), "{error}");
            assert!(error.contains(&format!("{{\"id\":{id}}} of 'docs'")), "{error}");
        }
        assert!(refused.load(Ordering::SeqCst) > 3);

        // The next change that fits brings the row back.
        fx.sql("UPDATE docs SET body = 'short' WHERE id = 1");
        fx.sql("DELETE FROM docs WHERE id > 2");
        fx.wait_live("docs", rows, &["1|later|s"]);
        assert_eq!(recorded(&fx).len(), 3);
        mirror.stop().unwrap_or_else(|e| panic!("{spill_threshold:?}: {e}"));
    }
}

/// Without a dead-letter table a refused row stops the mirror, with an error that names it. Rows
/// that are only too large together do not.
#[test]
fn a_refused_row_stops_the_mirror_by_default() {
    let Some(fx) = Fixture::start("refused_stop") else {
        return;
    };
    fx.each(&[DOCS, "CREATE PUBLICATION p FOR TABLE docs, other"]);
    let mut cfg = fx.config("s", "p");
    cfg.flush_interval = Duration::from_secs(20);
    fx.mirror(cfg.clone()).stop().unwrap();
    fx.sql("INSERT INTO docs SELECT g, 'new', repeat('d', 3000) FROM generate_series(1, 30) g");
    fx.sql("INSERT INTO other VALUES (1)");
    let mirror = Mirror::start(cfg.clone(), small_sink(&fx).0);
    fx.wait_live("other", "id", &["1"]);
    assert_eq!(fx.live("docs", "id").len(), 30);
    fx.sql("INSERT INTO docs VALUES (31, 'new', repeat('e', 20000))");
    let e = mirror.wait_error();
    assert!(matches!(e, DbError::PayloadTooLarge(_)), "{e:?}");
    for part in ["{\"id\":31} of 'docs'", "'public.docs' at 0/"] {
        assert!(e.to_string().contains(part), "{e}");
    }
    // The position stays before it, so the row arrives when the destination accepts it.
    let mirror = fx.mirror(cfg);
    wait_until("the large row", || fx.live("docs", "id").len() == 31);
    mirror.stop().unwrap();
}

/// A row that is within PostgreSQL's limits but over 64 MiB as JSON is refused before it is sent
/// to a destination over HTTP. It is recorded with its key, and the rows next to it are stored.
#[test]
fn a_row_over_the_http_limit_is_recorded() {
    let Some(fx) = Fixture::start("http_limit") else {
        return;
    };
    let srv = spawn_server(fx.db.as_ref().clone(), "127.0.0.1:0", 2).unwrap();
    let policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    let url = format!("http://{}", srv.addr);
    let sink = RemoteHttpTrajectDbSink::from_url(&url, None, None, None, policy).unwrap();
    fx.each(&[
        DOCS,
        "INSERT INTO docs VALUES (1, 'old', 'a'), (2, 'old', 'b')",
        "CREATE PUBLICATION p FOR TABLE docs, other",
    ]);
    let mirror = Mirror::start(dead_letter(fx.config("s", "p")), Arc::new(sink));
    fx.wait_live("docs", "id, status, body", &["1|old|a", "2|old|b"]);
    fx.sql(
        "BEGIN; UPDATE docs SET status = 'new', body = repeat('\"', 34000000) WHERE id = 1; \
         UPDATE docs SET status = 'new' WHERE id = 2; COMMIT",
    );
    wait_until("the row to be recorded", || recorded(&fx).len() == 1);
    fx.wait_live("docs", "id, status, body", &["2|new|b"]);
    let dlq = recorded(&fx);
    assert!(dlq[0].contains("{\"id\":1} of 'docs'"), "{dlq:?}");
    mirror.stop().unwrap();
    drop(srv);
}

/// A change over 64 MiB is recorded like any other row error when one of its new values is too
/// large. A deletion and a change of the key need only the key.
#[test]
fn changes_over_the_message_limit() {
    let Some(fx) = Fixture::start("large_message") else {
        return;
    };
    const LARGE: &str = "repeat('x', 70000000)";
    fx.each(&[
        DOCS,
        "ALTER TABLE docs REPLICA IDENTITY FULL",
        "CREATE TABLE plain(body text, id int PRIMARY KEY, status text)",
        "CREATE TABLE hidden(id int PRIMARY KEY, body text)",
        "INSERT INTO docs VALUES (1, 'new', 'a'), (2, 'new', 'b'), (3, 'new', 'c')",
        "INSERT INTO plain VALUES ('a', 1, 'new'), ('b', 2, 'new')",
        "CREATE PUBLICATION p FOR TABLE docs, plain, hidden, other",
    ]);
    let mut cfg = fx.config("s", "p");
    cfg.tables = ["docs", "plain", "other"].map(|t| format!("public.{t}")).to_vec();
    cfg.pgoutput_messages = true;
    cfg.tx_spill_threshold_bytes = Some(32 * 1024 * 1024);

    // Changes the mirror has no use for do not stop it, whatever their size.
    let mirror = fx.mirror(cfg.clone());
    fx.sql(&format!("INSERT INTO hidden VALUES (1, {LARGE})"));
    fx.sql(&format!("SELECT pg_logical_emit_message(false, 'app', {LARGE}) IS NOT NULL"));
    fx.sql("INSERT INTO other VALUES (1)");
    fx.wait_live("other", "id", &["1"]);

    fx.sql(&format!("UPDATE plain SET body = {LARGE} WHERE id = 1"));
    let e = mirror.wait_error();
    assert!(matches!(e, DbError::PayloadTooLarge(_)), "{e:?}");
    for part in [
        "row {\"id\":1} of 'public.plain'",
        "64 MiB",
        "column 'body' has 70000000 bytes",
        " at 0/",
    ] {
        assert!(e.to_string().contains(part), "{e}");
    }

    let mirror = fx.mirror(dead_letter(cfg));
    wait_until("the update to be recorded", || recorded(&fx).len() == 1);
    fx.wait_live("plain", "id, status", &["2|new"]);
    // Large only in PostgreSQL's old row: applied.
    fx.sql(&format!("UPDATE docs SET body = {LARGE} WHERE id IN (1, 2)"));
    wait_until("the updates to be recorded", || recorded(&fx).len() == 3);
    fx.sql("UPDATE docs SET body = 'small', status = 'back' WHERE id = 1");
    fx.sql("DELETE FROM docs WHERE id = 2");
    fx.sql(&format!("UPDATE docs SET id = 4, body = {LARGE} WHERE id = 3"));
    fx.sql("INSERT INTO other VALUES (2)");
    fx.wait_live("other", "id", &["1", "2"]);
    fx.wait_live("docs", "id, status, body", &["1|back|small"]);
    let dlq = recorded(&fx);
    assert_eq!(dlq.len(), 4, "{dlq:?}");
    assert!(dlq[0].starts_with("public.plain UPDATE") && dlq[3].starts_with("public.docs UPDATE"));

    // The old and the new row are only over the limit together, and the new one fits.
    fx.sql("INSERT INTO docs VALUES (5, 'new', repeat('y', 35000000))");
    let size = "id, status, length(body), substring(body, 1, 1)";
    fx.wait_live("docs", size, &["1|back|5|s", "5|new|35000000|y"]);
    fx.sql("UPDATE docs SET status = 'later', body = repeat('z', 35000000) WHERE id = 5");
    fx.wait_live("docs", size, &["1|back|5|s", "5|later|35000000|z"]);
    assert_eq!(recorded(&fx).len(), 4);
    mirror.stop().unwrap();
}

/// A row can be much larger as JSON than in PostgreSQL. It is still read back from the spill
/// file, and later updates see it, also when it is too large for the memory of recent rows.
#[test]
fn large_rows_are_read_back_from_the_spill_file() {
    let Some(fx) = Fixture::start("spilled_row") else {
        return;
    };
    fx.each(&[DOCS, "CREATE PUBLICATION p FOR TABLE docs, other"]);
    let mut cfg = fx.config("s", "p");
    cfg.tx_spill_threshold_bytes = Some(1024 * 1024);
    cfg.toast_cache_max_bytes = 4 * 1024 * 1024;
    let mirror = fx.mirror(cfg);
    let rows = "id, status, length(body), substring(body, 1, 1)";
    fx.sql("INSERT INTO docs VALUES (1, 'new', repeat('a', 2000000))");
    fx.wait_live("docs", rows, &["1|new|2000000|a"]);
    // 34 MB, and 68 MB as JSON.
    fx.sql("UPDATE docs SET body = repeat('\"', 34000000) WHERE id = 1");
    fx.wait_live("docs", rows, &["1|new|34000000|\""]);
    fx.sql("UPDATE docs SET status = 'later' WHERE id = 1");
    fx.wait_live("docs", rows, &["1|later|34000000|\""]);
    mirror.stop().unwrap();
}
