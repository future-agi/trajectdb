# TrajectDB Continuous Fuzzing Harness (`cargo-fuzz` / libFuzzer)

Standalone, zero-root-dependency `libfuzzer-sys` fuzzing suite covering all external wire protocols, storage formats, binary codecs, HSM/TEE parsers, and post-quantum cryptographic decoders in TrajectDB.

> **Workspace Isolation:** `fuzz/Cargo.toml` defines its own `[workspace]` table and is NOT referenced by the root `Cargo.toml` or `Cargo.lock`. Root `cargo test --locked`, `cargo clippy --locked`, and `cargo-deny` remain 100% deterministic with zero extra crates.

## Fuzz Targets

| Target | Attack Surface | Key Entrypoints Exercised |
|---|---|---|
| `fuzz_sql_parser` | SQL/ATQL lexer, parser, parameter binder, trajectory DSL | `tokenize_query`, `parse_query`, `bind_prepared_params`, `TrajectoryPattern::parse` |
| `fuzz_clickhouse_tcp` | ClickHouse Native TCP (`:9000`) wire protocol | `decode_clickhouse_lz4_frame`, `decode_raw_client_block_for_fuzz`, `read_varint`, `read_ch_string`, `ChType::parse`, `parse_iso8601_timestamp_ns`, `substitute_clickhouse_params` |
| `fuzz_pgwire` | PostgreSQL PGwire v3.0 (`:5432`) framing & SCRAM auth | Live loopback `PgWireConfig` session frames (`Q`/`P`/`B`/`D`/`E`/`S`), `ScramVerifier::parse_pg_format`, `verify_client_proof`, `bind_prepared_params` |
| `fuzz_tseg_ctseg` | `.tseg` / `.ctseg` footers, ZoneMap, FST, PGM, BP128, FSST, ALP | `ColumnarSegment::open_remote`, `SegmentZoneMap::decode`, `SegmentFstIndex::from_bytes`, `DeletionVector::decode`, `PgmIndex::from_bytes`, `decode_*_column*`, `FsstBlock::parse`, `bitunpack_*`, `decompress_adaptive` |
| `fuzz_kmip_ttlv` | OASIS KMIP 2.1 binary TTLV HSM codec | `KmipTtlvItem::decode`, nested structure depth & byte caps, roundtrip `encode` |
| `fuzz_video_gop` | H.264 / H.265 / AV1 GOP parser & ISO BMFF fMP4 validator | `parse_annex_b_nals`, `parse_avcc_nals`, `parse_h264_sps`, `parse_h265_sps`, `parse_av1_obus`, `parse_av1_sequence_header`, `parse_and_validate_mp4_boxes`, `VideoGopIndex::decode_bin`, `MultiCamRigIndex::decode_bin` |
| `fuzz_tee_attestation` | Intel TDX DCAP Quote v4 & AMD SEV-SNP Report v2 parsers | `TdxQuoteV4::parse`, `SevSnpReportV2::parse`, `TeeAttestationBundle::from_json_str`, `verify_tee_attestation` |
| `fuzz_pq_proofs_wire` | Post-Quantum KEM/DSA, `PROVE` proofs, Compliance Bundles & `TAE3` | `MlKem768*::from_bytes`, `MlDsa65*::from_bytes`, `Ed25519VerifyingKey::from_bytes`, `X25519PublicKey::from_bytes`, `VerifiableProof::from_json`, `ComplianceEvidenceBundle::from_json`, `decrypt_aead`, `decrypt_aead_pq_hybrid_with_keypair` |
| `fuzz_otlp_ingest` | OpenTelemetry OTLP Protobuf & JSON ingest | `parse_otlp_protobuf`, `parse_otlp_json` |
| `fuzz_json_and_proto` | Core JSON, LZ4 bounded, and Protobuf wire decoders | `json::parse`, `lz4::decompress_bounded`, `ProtoReader` |

## Running with `cargo-fuzz` (Nightly + libFuzzer + ASan)

```bash
# One-time install
rustup toolchain install nightly
cargo install cargo-fuzz

# Run any target for 60 seconds with AddressSanitizer
cargo +nightly fuzz run fuzz_sql_parser -- -max_total_time=60
cargo +nightly fuzz run fuzz_clickhouse_tcp -- -max_total_time=60
cargo +nightly fuzz run fuzz_pgwire -- -max_total_time=60
cargo +nightly fuzz run fuzz_tseg_ctseg -- -max_total_time=60
cargo +nightly fuzz run fuzz_kmip_ttlv -- -max_total_time=60
cargo +nightly fuzz run fuzz_video_gop -- -max_total_time=60
cargo +nightly fuzz run fuzz_tee_attestation -- -max_total_time=60
cargo +nightly fuzz run fuzz_pq_proofs_wire -- -max_total_time=60
```

## Running the Deterministic CI Fuzz Gate (Stable Rust, `< 5s`)

Every CI run executes a deterministic XorShift64* structure-aware mutator driving **16,000+ mutated adversarial inputs** (`2,000+` per attack surface across all 8 targets) on stable Rust with zero external crates:

```bash
cargo test --locked --test e2e_v111_post_compliance_fuzz
```
