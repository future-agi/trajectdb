# Raw benchmark reports, December 2026

This directory holds the raw outputs of the benchmark runs behind figures in the README and the benchmark pages. Run timestamps recorded in the files span 2026-12-03T01:02Z to 2026-12-05T09:15Z; where a host is recorded it is a GCP VM, and the table marks files that record none. They are copied unchanged from the working directory of the engineer who ran them. The curated artifacts in the other `benchmarks/` directories remain the primary sources. These files back the figures that had no committed artifact; the run scripts among them record method only.

Eight files were redacted to remove cloud project names, a storage bucket name, two VM host names, internal and external IP addresses, user names, home-directory paths and a local checkout path (`run_gcp_multinode.sh` also adds `GCP_PROJECT` / `--dry-run` guards before calling `gcloud`). Everything else in them is unchanged. The ephemeral VM names in run_gcp_multinode.sh (tdb-mn-*) were left in place. The table at the end gives the SHA-256 of each original and each committed copy.

## What each file backs

Hardware and date come from the file itself. "Not recorded" means the file does not state them.

| File | Backs | Hardware and date |
|---|---|---|
| `tpch_sf10_gcp/tdb_sf10_copart_report.json`, `duckdb_sf10_report.json`, `tdb_sf10_copart_query.log`, `vm_specs.txt`, `manifest.json` | TPC-H SF10 on `c4a-standard-16`: TrajectDB 0.766 s hot sum, 25.37 ms hot geomean and 16.075 s cold sum; DuckDB 2.0.1 1.340 s hot and 22.41 s cold; per-query Q11, Q16 and Q22 times. Same run as `benchmarks/tpch/gcp_sf10_c4a_standard_16.json`. | 16 vCPU Arm Neoverse-V2 (aarch64), 62 GiB RAM, GCP kernel (`vm_specs.txt`); DuckDB 2.0.1; SF10, 86,586,082 rows (`manifest.json`); no run date. The instance type `c4a-standard-16` and `dbgen` are recorded only in `benchmarks/tpch/gcp_sf10_c4a_standard_16.json`. Q11 used the SF1 `FRACTION` and returned 0 rows on both engines. |
| `v130_bench/r4_v4/report_200x.json`, `report_200x.md` | Multi-agent 200x suite (directory `v130_bench`; the file records no version): TrajectDB cold object store 27.31 GB, ClickHouse cold object store 114.06 GB; 4.18x computed from these. | `n2d-standard-32`, 10.34M-span 200x dataset. |
| `v130_bench/final/r7_v3/report_200x.json`, `v140_bench/final/v140_v3/report_200x.json`, `v140_bench/run_v140_bench.sh` | TrajectDB cold object store 30.03 GB (11.52x); 3.80x against ClickHouse 114.06 GB, computed. `run_v140_bench.sh` lines 146-185 show v140_v3 ran before tenant-partitioned compaction. | `n2d-standard-32`; v140_v3 dated 2026-12-05T04:47:00Z. |
| `v140_bench/final/report_200x_v140_merged.json`, `v140_v4/*`, `v140_nvme/*`, `v140_nvme/pass1_populate/target_traject_cold.json`, `run_v140_bench.sh` | Multi-agent 200x suite, v1.4.0: storage sizes and ratios (27.31 GB / 12.67x, 32.15 GB / 10.76x hot SSD, 46.04 GB / 7.51x ClickHouse hot), P50/P95 latencies, QPS, NVMe-ring results, 24/24 parity, TCO and cost columns. The merged report combines v140_v4 hot (05:49:35Z) with the v140_nvme pass1_populate cold run (05:50:28Z: P50/P95 173.62 / 616.03 ms, 3,031 QPS). It was assembled after the run; its generated_at_utc (05:50:02Z) precedes its cold input. The plain v140_v4 cold run recorded 187.87 / 783.57 ms and 3,110 QPS. | `n2d-standard-32`, 128 GiB; v140_v4 2026-12-05T05:49:35Z to 05:50:02Z; v140_nvme 05:50:28Z to 05:50:40Z. |
| `scale_200x_vs_clickhouse/report_200x.json`, `target_ch_cold.json` | ClickHouse cold object store 114.06 GB / 3.03x and ClickHouse hot 46.04 GB / 7.51x; ClickHouse cold P50/P95 457.0 / 28,329.1 ms. | Same dataset and VM type; ClickHouse cold measured once, 2026-12-03T03:13:26Z. |
| `scale_200x_vs_clickhouse_v2/report_200x.json`, `report_200x.md` | Category D 32-worker QPS (TrajectDB hot 170.4, cold 175.1); ClickHouse cold GCS storage cost, linearly projected to 10 TB / 100 TB / 1 PB raw: $66 / $660 / $6,601 per month (column totals $7,645 / $72,662 / $721,315). | `n2d-standard-32`, 128 GiB; 2026-12-03T15:42:25Z. |
| `v150_bench/cold_200x_v3/report_200x.json` | v1.5.0 cold-only 200x run. | `n2d-standard-32`, 128 GiB; 2026-12-05T09:15:21Z. |
| `10k_run3/report_10k.md` | 10K-query distributed suite. | Host not recorded; 2026-12-03T01:02:37Z. |
| `report_1b_cold_gcs.json` | 1B spans on cold object storage: 58.81 GB, 58.8 B/span, 1.81M spans/s segment build (`build_spans_per_sec`); cold 6.70 / 44.6 / 90.8 ms for the single-workspace, single-project and 1M-span-trace queries (B5, B3, B6). Full-scan queries took 4.2 to 8.1 s cold and the needle query 5.4 s. | Not recorded. |
| `v110_bench/linux_32vcpu_v110.log` | v1.10.0 microbenchmarks: 4D Morton bounding-box and 3D IoU, 8-camera fMP4, ML-DSA-65 verify, offline PROVE TRACE / PROVE ERASURE. | 32-thread Linux VM, v1.10.0. |
| `v111_bench/linux_32vcpu_v111_r3.log` | v1.11.0: CatalogV3 cold mount 0.18 ms over 100k segments / 10B spans (prune 0.286 ms cold, 2.6 µs warm), 8-shard BroadcastJoin against RepartitionedGraceShuffleJoin (97.28% less network), BP128 sizes and decode speeds, TPC-H 8-query subset at harness `sf=1.0` (150,000 orders, 599,998 lineitem rows: TPC-H SF0.1 size), v1.11.0 baseline. | GCP VM, 32 vCPU AMD EPYC 7B13, us-central1-a, v1.11.0. |
| `v112_linux_epyc_bench_final.log`, `tpch_v112.json`, `tpch_v112_final.json`, `clickbench_v112_final.json` | v1.12.0 single-node runs: `.ctseg` hot path at 1M rows, ClickBench 1M, TPC-H 8-query subset at harness `sf=1.0` (SF0.1 row counts), `parity_failures: 0` as recorded (no reference-engine results in these files). | 32-vCPU Linux (log banner); CPU model and run date not recorded. |
| `v170_bench/clickbench_1m.json`, `tpch_sf02.json`, `tpch_sf02.txt`, `dag_algebra_50k.txt` | v1.7.0: DuckDB ClickBench 1M reference, TPC-H 8-query subset at harness `sf=0.2` (30,000 orders, 120,000 lineitem rows: SF0.02 size) against DuckDB; TrajectDB faster cold on 6 of 8, Merkle-DAG algebra. | Not recorded. |
| `v180_bench/00_host_info.txt`, `02_ann_1m_rabitqpp.txt`, `04_edge_prolly_xchacha.txt`, `run_vm_v180.sh` | v1.8.0: 1M x 384d, 100-tenant ANN (RaBitQ++), 32 threads: 25,699 QPS at recall@10 0.6335 (B=2, no rerank, np=8); 11,829 QPS at 0.8315 (B=4, no rerank, np=8); 0.9995 recall@10 at 1,325 QPS (B=4 with rerank, np=32); edge Prolly-tree sync and storage against SQLite WAL. | GCP VM, 32 vCPU AMD EPYC 7B13, us-central1-a. |
| `v150_bench/edge_vs_sqlite.txt` | Edge storage against SQLite WAL. | Not recorded. |
| `v190_bench/06_cow_branching.txt`, `07_streaming_alerts.txt` | v1.9.0: copy-on-write branch creation, streaming alert latency. | Not recorded. |
| `jsonbench_100m_gcp/parity_jsonbench_100m.json` | JSONBench 100M: 5 of 5 results match both DuckDB modes. | Not recorded (the committed `benchmarks/jsonbench/gcp_100m_c4a_standard_16.json` names `c4a-standard-16`; no file records a run date). |
| `clickbench_43/clickbench_43_gap_report.md` | Published ClickBench references on AWS `c6a.4xlarge` used for comparison. | Published results: ClickHouse 2026-12-09, others 2026-11-12. Host and date of the report's own 1M run not recorded. |
| `run_gcp_multinode.sh`, `multinode_gcp/run_gcp_multinode.output.log` | 3-VM cluster (coordinator plus 2 shard VMs, shards with `--wal-fsync-every 1`): 25,000 traces / 50,000 spans ingested at 116,233.5 spans/s; 32 clients for 30 s: 78,680.2 scatter-gather QPS, P50 / P95 / P99 0.362 / 0.760 / 1.111 ms, 0 errors (the `BENCHMARK_JSON` block of the log). The script's SIGKILL and WAL recovery step did not run: its ssh call failed, as the log shows. | 3 x `c4a-standard-8` (ARM64), europe-west3-a (the log's provisioning lines); the build lines are dated 11 December. |

## Console output excerpts

Some runs left no report file. Their only record is the console output of the commands that ran them. `console/` holds the lines of that output which carry the figures, with a header naming the log and its line numbers. Cloud project and bucket names, VM host names, IP addresses, user names and local paths are replaced with `<...>` placeholders, so the excerpts are not byte-identical to the logs. The checksum table gives the SHA-256 of each whole source log and of each committed excerpt.

| File | Backs | Notes |
|---|---|---|
| `console/tpch_sf10_c4a_run2_and_soak.txt` | A second TPC-H SF10 run on `c4a-standard-16` (europe-west3-a): load 21.69 s; TrajectDB cold sum 16.106 s and hot-min sum 0.727 s (geomean 23.07 ms); per-query times for both engines; DuckDB 2.0.1 cold sum 22,258.66 ms and hot sum 1,795.89 ms. On a per-query comparison, TrajectDB is faster hot on 22 of 22 and cold on 21 of 22 (Q22 cold is slower: 122.36 vs 113.25 ms). Also the 64-client mixed soak that followed. | The JSON reports of this run were not copied off the VM, so these lines are its only record. Q11 used the SF1 `FRACTION` and returned 0 rows on both engines. Q15 returned 1 row in TrajectDB and 0 rows in DuckDB. DuckDB's times include converting each result row in Python. |
| `console/multiagent_1x_vs_clickhouse.txt` | The 1x multi-agent rows against ClickHouse (TrajectDB 467.8 MiB, 21.84x; ClickHouse hot SSD 808.3 MiB). | |
| `console/clickhouse_200x_sizes.txt` | The ClickHouse version (26.12.1.1499) and the stored sizes of the 200x runs (46.04 GB hot SSD, 114.06 GB cold object store). | |
| `console/cold_gcs_1b_boot.txt` | The 1B-span cold object-store run: stateless boot 10.29 s and the local segment count. | |
| `console/v140_cold_and_nvme_run.txt` | The v1.4.0 cold object-store and NVMe-ring runs, including the 540 MiB NVMe cache ring and the local segment count. | |
| `console/v180_host_and_microbench.txt` | v1.8.0 microbenchmarks on a 32-vCPU AMD EPYC VM: context-compaction DAG 22.4 µs, PC01 LiDAR 10.25x lossless at 252 MB/s, TA01 stereo audio 2.88x, TAE3 suite 6 at 5.52 / 5.55 GB/s (32 threads), ROS 2 shadow-mode flight recorder 7.04M frames/s with 95.6% bandwidth saved. | |
| `console/crypto_startup_kats.txt` | The startup cryptographic self-test (known-answer tests). | |
| `console/edge_wasm_e2e.txt` | The edge WebAssembly build size in that run (214.7 KiB gzip, 581.6 KiB raw) and its end-to-end tests. | Sizes change with every build; the CI budget check is the current reference. |
| `console/v190_header.txt` | The header of the v1.12.0 single-node run (final v1.12.0 source on a 32-vCPU AMD EPYC 7B13 VM). | The file name comes from the working directory it was copied from; the lines are from the v1.12.0 run. |
| `console/supply_chain_audit.txt` | The `cargo audit` / `cargo deny` run reporting no known RustSec advisories at that commit. | Advisories change over time; CI re-checks on every pull request. |
| `console/fastcdc_dedup.txt` | FastCDC shift-invariant deduplication of 92.9%. | |

## Method notes

- **200x storage sizes.** The four v1.4.0 storage sizes were passed to the report generator as byte-override flags (`run_v140_bench.sh`). TrajectDB hot came from `du -sb` of the local shard directory; TrajectDB cold came from `gcloud storage du -s` of the whole GCS prefix. The ClickHouse sizes are the constants 46,041,781,373 and 114,063,322,457 bytes; no file records when they were measured, and the 2026-12-03T09:13:45Z report records ClickHouse cold as 114.061 GB. The committed harness under `benchmarks/prod_200x_suite/` treats a whole-prefix `du` as diagnostic only and does not publish runs that use byte overrides, so it would not publish these sizes.
- **Cross-run ratios.** Some ratios compare different runs, for example ClickBench 1M TrajectDB v1.12.0 against the v1.7.0 DuckDB reference. Each row above names the files involved.
- **TPC-H SF10 Q11.** The `c4a-standard-16` run used the SF1 `FRACTION` at SF10, so Q11 returned no rows. Later runs use `0.0001 / SF`.

## Checksums

SHA-256 of the eight redacted files, before and after redaction:

| File | Original | Committed copy |
|---|---|---|
| `v140_bench/run_v140_bench.sh` | `ba502757f938fe20e6a47b814c80e27bbcfe156ce479fcabe63f751557af72b3` | `68e363ac27abd145ed1ef99910a70ccbadc4ace509e1a38c352609bfdc9a3354` |
| `v110_bench/linux_32vcpu_v110.log` | `328cf15d031c84587d8eebf08670c5bca08215ad81475a0446927b0e5a984807` | `ab8cb43dc0b822c6cad842b26edbdeade890b48ac9a5f0baaf3100da94b45680` |
| `v111_bench/linux_32vcpu_v111_r3.log` | `897e3e7d8cad53de287fc1d657f4bcf84accc6563b10181878b668fb760a3fa8` | `9a396b24a51e93abcc1a48be549128c0871de0fd21acc0443fbec12f2fd240b5` |
| `tpch_sf10_gcp/vm_specs.txt` | `22bf34d714c7f2ed74b8421663d0792e47cbde2056e4d1868022b7775ffb74c3` | `632dcb001b95b6df696163e0f811cf28d2574f0c17dcc2be06e1c1e544cbc4f6` |
| `v180_bench/00_host_info.txt` | `e0ed1039cbde0597acc0e89c924d2261ba9c88ff1ac43ebb6c65a9f976e6439e` | `29138263827d28f3532235ffcb039c2cfeadfc6b0146ecbc442524d2f8e246d2` |
| `v180_bench/run_vm_v180.sh` | `d468299a00c2b51fc3f966a92c1df04c6ba50981c51c32fd071ccc1874200811` | `848468176789be5a774d66a9b124bb96a91f9f0499666435ac13b97d62512573` |
| `run_gcp_multinode.sh` | `f668bb339063111a0efcf05a00ca31d53f050bb819e54998b1e1ef63de82a5a1` | `d5423c38c60ac5818cd0b822813f8512c3079fbc22586d5bc68b6fd4cff65156` |
| `multinode_gcp/run_gcp_multinode.output.log` | `2a39ef46c46b4362ce26ffc3df11a42951eb43e838e662cf97ab446c4844795d` | `9e593ad4c162aa59dc1736fd700ab144a40ae0bd749bdd9fa485264cd422d23e` |

The other 37 report files are byte-for-byte copies.

SHA-256 of each console excerpt's whole source log, and of the committed excerpt:

| Excerpt | Source and lines | Whole source log | Committed excerpt |
|---|---|---|---|
| `console/multiagent_1x_vs_clickhouse.txt` | `steps/10535/output.txt` lines 1-30 | `53816deb427a6ee520a98ccb97c83ffdfbd6e3189b9b968263ccb0e67ad2d4e6` | `f23aa1e36c47f24b9e667f1e7bd06a730dc872b2ff503d4a65ba2f9006277439` |
| `console/clickhouse_200x_sizes.txt` | `steps/11105/output.txt` lines 1-30 | `e7259028f933c217bc4705f71a8572935dbf0b1b17e56e4f7999af457442be7d` | `0267f823ac2ba147224862e3b6d2d9cab06ef07ffb27746e6e5b34a94aab1904` |
| `console/cold_gcs_1b_boot.txt` | `steps/12601/output.txt` lines 28-52 | `9fc59e06fbe3ab8260ce7d61ac81c6effbb6ea9fb185c47a26b0e576091e36c8` | `288c56400585ae8cd191a005338cef9b67302175c11a01436a1f397077ec47cd` |
| `console/v140_cold_and_nvme_run.txt` | `tasks/task-16347.log` lines 100-140, 205-270 | `dcb65c2770a0d6d28ec29059e78840e770f91c5bbe9a7f4512fb4d40b0ff2289` | `b3b28bb7697bfdd15a863e8f26af0b73e27998569c339287a8de0c915bc66e29` |
| `console/v180_host_and_microbench.txt` | `tasks/task-17960.log` lines 1-15, 612-766 | `5985bc5979fa438c2ec28ff7e0ec25031d2885e49160d858a0bd1a49078d2fee` | `8b07c29e67c13c56fff90cef13ddb5f34ab6555402f30d0e36917b0240b70579` |
| `console/crypto_startup_kats.txt` | `tasks/task-19072.log` lines 92-110 | `cc6c4cba572729ca0d9050c3638b9576325aba95ee78811a75b719f24ca7e279` | `b9dcf0f54631da286db5588554c53e71d5bfc0ec02d6722b70e065b77895798d` |
| `console/edge_wasm_e2e.txt` | `tasks/task-19362.log` lines 20-40 | `f69fb9236887fb02f3f42ec059779658df7fe38e57cde157062a7eed96f69643` | `98ee56d92be9f547f76492546cc8036e4bbeb46346f0f4aeff3cdd37e02c711f` |
| `console/v190_header.txt` | `tasks/task-19531.log` lines 1-12 | `ad18910c50084154fb763125ee738733a1a82c62530fdb22815d72108b96e7f7` | `f1597708e7627c2f19428122ae5f24b64594db1a0286c40f930f07a8e01a1952` |
| `console/tpch_sf10_c4a_run2_and_soak.txt` | `tasks/task-22249.log` lines 1-8, 2030-2155 | `225c3d3d92e864ec0c0fe4af62bb7d37cc454066862656b0b35842f5b0d53e74` | `27bab78fdf3dd60c4d6afb656962ee38a8ef72fc81b54357c54cc3f497ef344a` |
| `console/supply_chain_audit.txt` | `tasks/task-25995.log` lines 435-485 | `30f902b1785878f03cfdf23c05a4ea799ec0ef93c7339be1c58378b9a00263c9` | `f2326a8b8b3a33b3ae138e37c4d9ca03bc54d144859e71262df75b44c00c3e2e` |
| `console/fastcdc_dedup.txt` | `tasks/task-31920.log` lines 10-25 | `053236f8b5b77cf8fb29bf7abca96273f483feb9317ac40ea621355a9dbdb5a1` | `8bae10d2c12b29de8ab203a195810ee7786021f5ecf5381295ce3fb950b8366e` |
