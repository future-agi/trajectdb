//! TRA-124: the methodology page must name the multi-process cluster client and show only
//! flags that the client and the `trajectdb` binary accept, its figures must match the
//! committed report, and no cluster row may present that report as proof that every
//! result cache was off (it records coordinator cache hits only).

use std::fs;

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

#[test]
fn tra124_methodology_documents_cluster_client_and_cache_scope() {
    let page = read("docs/benchmarks/methodology.md");
    let (_, rest) = page
        .split_once("{#cluster}")
        .expect("docs/benchmarks/methodology.md must have a {#cluster} section");
    let section = rest.split("\n## ").next().unwrap_or(rest);
    assert!(section.contains("multinode_cluster_bench"), "{section}");

    let client = read("examples/multinode_cluster_bench.rs");
    for flag in [
        "--coord",
        "--traces",
        "--clients",
        "--duration-secs",
        "--unique-nonce",
        "--require-uncached",
        "--out-json",
    ] {
        assert!(section.contains(&format!("{flag} ")), "cluster section must show {flag}");
        assert!(client.contains(&format!("\"{flag}\"")), "cluster client no longer accepts {flag}");
    }
    let cli = read("src/bin/trajectdb.rs");
    for flag in ["--disable-query-cache", "--no-coord-query-cache", "--shards", "--node-id"] {
        assert!(section.contains(flag), "cluster section must show {flag}");
        assert!(cli.contains(&format!("\"{flag}\"")), "trajectdb no longer accepts {flag}");
    }

    let report = read("benchmarks/cluster/gcp_multinode_n2d_standard_32.json");
    for field in [
        "\"total_queries\": 53025",
        "\"coord_scatter_queries_delta\": 53025",
        "\"coord_query_cache_hits_delta\": 0",
    ] {
        assert!(report.contains(field), "update the cluster section when the report changes: {field}");
    }
    assert!(section.contains("53,025"), "cluster section must quote the report's total_queries");

    for doc in ["README.md", "docs/benchmarks/results-summary.md"] {
        let text = read(doc);
        let rows: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with('|') && l.contains("gcp_multinode_n2d_standard_32.json"))
            .collect();
        assert!(!rows.is_empty(), "{doc} must keep its cluster row");
        for row in rows {
            assert!(
                !row.contains("Result cache off"),
                "{doc}: the cluster report records coordinator cache hits only: {row}"
            );
            assert!(
                row.to_ascii_lowercase().contains("coordinator"),
                "{doc}: the cluster cache figure must be scoped to the coordinator: {row}"
            );
        }
    }
}
