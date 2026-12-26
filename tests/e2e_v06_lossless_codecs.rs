//! End-to-End Integration Suite for v0.6 Pure-Rust Lossless Codecs & Multimodal Storage Wiring:
//! 1. Bit-exact `f32` lossless vector persistence (`TV01` in `.thnsw` v3 `THN3`, 1536-dim + `-0.0` bits)
//! 2. FastCDC shift-invariant multimodal blob deduplication (`FM01`) + PNG/JPEG magic-byte passthrough + restart
//! 3. Lossless raw image (`Rgb8`, `Rgba8`, `Gray16`) + 5-frame temporal delta chain (`FD01`/`TD01`) + restart
//! 4. Live HTTP API (`/api/v1/blobs`, `/api/v1/media/image`, `/api/v1/stats`, RBAC 401/403, `Idempotency-Key`)

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::codec::base64::{base64_decode, base64_encode};
use trajectdb::codec::compress::{CompressionCodec, CompressionProfile};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::media::PixelFormat;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{now_unix_nanos, Hash256, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::RoleDef;
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::storage::merkle_dag::MerkleDagStore;
use trajectdb::storage::vector::{l2_normalize, DistanceMetric, HnswIndex};

fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_v06_codecs_{tag}_{}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

/// Deterministic Box-Muller-like pseudo-Gaussian normalized 1536-dim embedding generator.
fn make_embedding_1536(seed: u64) -> Vec<f32> {
    let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
    let mut next_u = || -> f32 {
        s = s
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        // Uniform in (-1, 1)
        let u = ((s >> 40) as f32) / ((1u64 << 24) as f32);
        u * 2.0 - 1.0
    };
    let mut v = Vec::with_capacity(1536);
    for _ in 0..1536 {
        // Sum of 4 uniforms approximates Gaussian distribution (realistic transformer embeddings)
        let g = (next_u() + next_u() + next_u() + next_u()) * 0.25;
        v.push(g);
    }
    l2_normalize(&mut v);
    v
}

fn synthetic_ui_rgba(width: usize, height: usize) -> Vec<u8> {
    let mut px = vec![0u8; width * height * 4];
    for y in 0..height {
        for x in 0..width {
            let off = (y * width + x) * 4;
            let (r, g, b, a) = if y < 24 {
                (22u8, 28u8, 44u8, 255u8)
            } else if x < 48 {
                (30, 36, 52, 255)
            } else if (64..200).contains(&x) && (50..180).contains(&y) {
                if x == 64 || x == 199 || y == 50 || y == 179 {
                    (255, 72, 16, 255)
                } else {
                    (
                        (236 - (y - 50) / 4) as u8,
                        (242 - (x - 64) / 8) as u8,
                        248,
                        255,
                    )
                }
            } else {
                ((16 + y / 16) as u8, (20 + x / 16) as u8, 34, 255)
            };
            px[off] = r;
            px[off + 1] = g;
            px[off + 2] = b;
            px[off + 3] = a;
        }
    }
    px
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let head_str = std::str::from_utf8(&raw[..split]).unwrap();
    let mut lines = head_str.lines();
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut resp_headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    (status, resp_headers, raw[split + 4..].to_vec())
}

/// Test 1: Exact `f32` lossless vector persistence across `.thnsw` restart
/// (1536-dim embeddings + `-0.0` bit-exact verification + compressed < raw!).
#[test]
fn test_1_exact_f32_lossless_vectors_thnsw_restart() {
    let dir = temp_dir("exact_vectors");

    // 1a. Direct HnswIndex 1536-dim save/load roundtrip
    let mut hnsw = HnswIndex::new(1536, DistanceMetric::Cosine);
    let mut expected_vecs: Vec<(u32, TraceId, SpanId, Vec<f32>)> = Vec::new();
    for i in 0..12u64 {
        let mut emb = make_embedding_1536(100 + i);
        // Plant exact IEEE-754 `-0.0` and `+0.0` sentinels at distinct indices
        emb[0] = -0.0f32;
        emb[1] = 0.0f32;
        emb[777] = -0.0f32;
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let node_id = hnsw.insert(tid, sid, &emb);
        expected_vecs.push((node_id, tid, sid, emb));
    }

    let thnsw_path = dir.join("direct_1536.thnsw");
    hnsw.save(&thnsw_path).unwrap();
    let loaded = HnswIndex::load(&thnsw_path).unwrap();

    let (raw_bytes, compressed_bytes) = loaded.lossless_vector_stats();
    assert_eq!(raw_bytes, (12 * 1536 * 4) as u64);
    assert!(
        compressed_bytes > 0 && compressed_bytes < raw_bytes,
        "expected TV01 lossless vector compression < raw ({compressed_bytes} vs {raw_bytes})"
    );

    for (node_id, tid, sid, orig) in &expected_vecs {
        let got = loaded
            .get_exact_vector(*node_id)
            .expect("exact vector missing after .thnsw reload");
        assert_eq!(got.len(), 1536);
        assert_eq!(got[0].to_bits(), (-0.0f32).to_bits(), "-0.0 sign bit lost");
        assert_eq!(got[1].to_bits(), 0.0f32.to_bits(), "+0.0 sign bit mismatch");
        assert_eq!(got[777].to_bits(), (-0.0f32).to_bits());
        for (idx, (a, b)) in orig.iter().zip(got.iter()).enumerate() {
            assert_eq!(
                a.to_bits(),
                b.to_bits(),
                "bit mismatch at node {node_id} dim {idx}"
            );
        }
        let by_span = loaded
            .get_exact_vector_for_span(*tid, *sid)
            .expect("lookup by span");
        assert_eq!(by_span[0].to_bits(), (-0.0f32).to_bits());
    }

    // Verify fast RaBitQ + SQ8 search still finds exact top-1 match after reload
    let hits = loaded.search(&expected_vecs[5].3, 3);
    assert!(!hits.is_empty());
    assert_eq!(hits[0].trace_id, expected_vecs[5].1);

    // 1b. Full TrajectDb 1536-dim persistence across DB restart + stats + scrubber
    let db_dir = dir.join("db");
    let mut cfg = DbConfig::new(&db_dir);
    cfg.vector_dim = 1536;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;

    let mut inserted_spans = Vec::new();
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        for i in 0..8u64 {
            let mut emb = make_embedding_1536(500 + i);
            emb[0] = -0.0f32;
            emb[1535] = -0.0f32;
            let tid = TraceId::new_random();
            let sid = SpanId::new_random();
            let sp = Span {
                trace_id: tid,
                span_id: sid,
                name: format!("embed_span_{i}"),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                start_ns: 1_735_000_000_000_000_000 + i * 1_000_000,
                end_ns: 1_735_000_000_010_000_000 + i * 1_000_000,
                embedding: Some(emb.clone()),
                ..Span::default()
            };
            db.ingest_span(sp).unwrap();
            inserted_spans.push((tid, sid, emb));
        }
        db.flush().unwrap();
    }

    // Reopen fresh TrajectDb instance and verify bit-exact vectors + stats + VERIFY INTEGRITY
    {
        let db2 = TrajectDb::open(cfg).unwrap();
        let st = db2.stats().unwrap();
        assert_eq!(st.vector_nodes, 8);
        assert_eq!(st.vector_raw_bytes, (8 * 1536 * 4) as u64);
        assert!(
            st.vector_compressed_bytes > 0 && st.vector_compressed_bytes < st.vector_raw_bytes,
            "expected DB vector_compressed_bytes {} < vector_raw_bytes {}",
            st.vector_compressed_bytes,
            st.vector_raw_bytes
        );

        for (tid, sid, orig) in &inserted_spans {
            let got = db2
                .get_exact_vector(*tid, *sid)
                .unwrap()
                .expect("exact vector persisted across DB restart");
            assert_eq!(got.len(), 1536);
            assert_eq!(got[0].to_bits(), (-0.0f32).to_bits());
            assert_eq!(got[1535].to_bits(), (-0.0f32).to_bits());
            for (a, b) in orig.iter().zip(got.iter()) {
                assert_eq!(a.to_bits(), b.to_bits());
            }
        }
        let scrub = db2.verify_integrity().unwrap();
        assert!(
            scrub.is_healthy(),
            "VERIFY INTEGRITY failed after THN3 save: {:?}",
            scrub.corruptions_found
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Test 2: FastCDC multimodal blob dedup (128 KiB+ blob + 37-byte prefix shift -> >90% chunk dedup!)
/// + PNG/JPEG magic-byte passthrough + DB restart persistence!
#[test]
fn test_2_fastcdc_multimodal_blob_dedup_passthrough_and_restart() {
    let dir = temp_dir("fastcdc_blobs");

    // Generate deterministic 256 KiB pseudo-random binary payload (contains 128 KiB+ shift test)
    let mut s: u64 = 0xDEAD_BEEF_CAFE_BABE;
    let orig_blob: Vec<u8> = (0..256 * 1024)
        .map(|_| {
            s = s
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (s >> 56) as u8
        })
        .collect();

    // Exact 37-byte prefix shift
    let mut shifted_blob = Vec::with_capacity(orig_blob.len() + 37);
    shifted_blob.extend_from_slice(b"SHIFT_37_BYTES_PREFIX_FASTCDC_TEST_01");
    assert_eq!(shifted_blob.len(), 37);
    shifted_blob.extend_from_slice(&orig_blob);

    // Synthetic PNG and JPEG payloads (magic-byte circumvention -> zero-CPU Raw passthrough)
    let mut fake_png = b"\x89PNG\r\n\x1a\n".to_vec();
    fake_png.extend(vec![0xAB; 12_000]);
    let mut fake_jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0];
    fake_jpeg.extend(vec![0xCD; 24_000]);

    let (orig_hash, shifted_hash, png_hash, jpeg_hash);
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let info1 = db.put_blob_fastcdc(&orig_blob).unwrap();
        assert_eq!(info1.raw_bytes, orig_blob.len() as u64);
        assert!(info1.chunk_count >= 10, "expected >=10 FastCDC chunks, got {}", info1.chunk_count);
        assert_eq!(info1.deduped_chunks, 0);
        assert_eq!(info1.media_format, "unknown");
        orig_hash = info1.blob_hash;

        let info2 = db.put_blob_fastcdc(&shifted_blob).unwrap();
        assert_eq!(info2.raw_bytes, shifted_blob.len() as u64);
        assert_ne!(info2.blob_hash, info1.blob_hash);
        let dedup_pct = (info2.deduped_chunks as f64) / (info2.chunk_count as f64);
        assert!(
            dedup_pct > 0.90,
            "expected >90% FastCDC chunk dedup after 37B prefix shift, got {:.1}% ({}/{})",
            dedup_pct * 100.0,
            info2.deduped_chunks,
            info2.chunk_count
        );
        assert!(
            info2.stored_bytes * 5 < info1.stored_bytes,
            "expected dramatic physical byte savings on shifted blob ({} vs {})",
            info2.stored_bytes,
            info1.stored_bytes
        );
        shifted_hash = info2.blob_hash;

        // PNG and JPEG magic-byte detection & Raw passthrough
        let png_info = db.put_blob_fastcdc(&fake_png).unwrap();
        assert_eq!(png_info.media_format, "png");
        assert_eq!(png_info.chunk_count, 1);
        png_hash = png_info.blob_hash;

        let jpeg_info = db.put_blob_fastcdc(&fake_jpeg).unwrap();
        assert_eq!(jpeg_info.media_format, "jpeg");
        jpeg_hash = jpeg_info.blob_hash;

        // Verify direct Merkle chunk codec for PNG is strictly Raw (magic-byte circumvention!)
        let merkle_dir = dir.join("merkle_direct");
        let mut ms = MerkleDagStore::open(&merkle_dir)
            .unwrap()
            .with_profile(CompressionProfile::MaxRatio);
        let png_chunk_hash = ms.intern_blob(&fake_png).unwrap();
        assert_eq!(
            ms.chunk_codec(png_chunk_hash).unwrap(),
            Some(CompressionCodec::Raw),
            "PNG magic bytes must bypass compression and store as TC01 Raw"
        );
        let jpeg_chunk_hash = ms.intern_blob(&fake_jpeg).unwrap();
        assert_eq!(
            ms.chunk_codec(jpeg_chunk_hash).unwrap(),
            Some(CompressionCodec::Raw),
            "JPEG magic bytes must bypass compression and store as TC01 Raw"
        );

        db.flush().unwrap();
    }

    // Restart DB and verify 100% bit-exact recovery + oversized compressed payload cap + VERIFY INTEGRITY
    {
        let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        assert_eq!(
            db2.get_blob_fastcdc(&orig_hash, 1024 * 1024).unwrap().unwrap(),
            orig_blob
        );
        assert_eq!(
            db2.get_blob_fastcdc(&shifted_hash, 1024 * 1024).unwrap().unwrap(),
            shifted_blob
        );
        assert_eq!(
            db2.get_blob_fastcdc(&png_hash, 1024 * 1024).unwrap().unwrap(),
            fake_png
        );
        assert_eq!(
            db2.get_blob_fastcdc(&jpeg_hash, 1024 * 1024).unwrap().unwrap(),
            fake_jpeg
        );
        // Missing blob returns Ok(None)
        assert!(db2.get_blob_fastcdc(&Hash256::ZERO, 1024).unwrap().is_none());
        // Pre-allocation max_bytes bound rejects oversized blob
        assert!(db2.get_blob_fastcdc(&orig_hash, 1024).is_err());

        let scrub = db2.verify_integrity().unwrap();
        assert!(
            scrub.is_healthy(),
            "VERIFY INTEGRITY failed on FastCDC FM01 + TC01 chunks: {:?}",
            scrub.corruptions_found
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Test 3: Lossless Raw Image (`Rgb8`, `Rgba8`, `Gray16` depth map) + 5-frame sequential
/// temporal delta chain (`FD01`/`TD01`) + DB restart persistence + bit-for-bit equality!
#[test]
fn test_3_lossless_raw_images_and_5_frame_delta_chain_restart() {
    let dir = temp_dir("lossless_images");

    // Rgb8 camera frame (256x256)
    let mut rgb = Vec::with_capacity(256 * 256 * 3);
    for y in 0..256usize {
        for x in 0..256usize {
            rgb.push(((x / 2) + (y / 4)) as u8);
            rgb.push(((x / 2) + (y / 4) + 10) as u8);
            rgb.push(((x / 2) + (y / 4) + 22) as u8);
        }
    }

    // Gray16 16-bit depth map (256x256)
    let mut depth16 = Vec::with_capacity(256 * 256 * 2);
    for y in 0..256u16 {
        for x in 0..256u16 {
            let mm = 1000u16 + x * 4 + y * 3;
            depth16.extend_from_slice(&mm.to_le_bytes());
        }
    }

    // 5-frame sequential Rgba8 UI/camera stream (each frame modifies a small 28x28 moving patch)
    let mut frames: Vec<Vec<u8>> = Vec::with_capacity(5);
    let base_rgba = synthetic_ui_rgba(256, 256);
    frames.push(base_rgba);
    for step in 1..5usize {
        let mut next = frames[step - 1].clone();
        let ox = 60 + step * 20;
        let oy = 60 + step * 16;
        for y in oy..oy + 28 {
            for x in ox..ox + 28 {
                let off = (y * 256 + x) * 4;
                next[off] = next[off].wrapping_add((step * 23) as u8);
                next[off + 1] = next[off + 1].wrapping_sub((step * 11) as u8);
                next[off + 2] ^= (step * 0x19) as u8;
            }
        }
        frames.push(next);
    }

    let (rgb_hash, depth_hash);
    let mut frame_hashes = Vec::with_capacity(5);
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

        let rgb_info = db
            .put_raw_image_lossless(256, 256, PixelFormat::Rgb8, &rgb, None)
            .unwrap();
        assert!(!rgb_info.is_delta);
        assert!(rgb_info.stored_bytes * 3 < rgb_info.raw_bytes);
        rgb_hash = rgb_info.media_hash;

        let depth_info = db
            .put_raw_image_lossless(256, 256, PixelFormat::Gray16, &depth16, None)
            .unwrap();
        assert!(!depth_info.is_delta);
        assert!(depth_info.stored_bytes * 4 < depth_info.raw_bytes);
        depth_hash = depth_info.media_hash;

        // Frame 0: keyframe (TI01)
        let f0 = db
            .put_raw_image_lossless(256, 256, PixelFormat::Rgba8, &frames[0], None)
            .unwrap();
        assert!(!f0.is_delta);
        assert!(f0.codec.starts_with("ti01"));
        assert!(f0.stored_bytes * 3 < f0.raw_bytes);
        frame_hashes.push(f0.media_hash);

        // Frames 1..5: chained FD01/TD01 temporal deltas
        for step in 1..5usize {
            let prev_h = frame_hashes[step - 1];
            let fi = db
                .put_raw_image_lossless(256, 256, PixelFormat::Rgba8, &frames[step], Some(&prev_h))
                .unwrap();
            assert!(
                fi.is_delta,
                "frame {step} expected FD01 temporal delta, got keyframe ({}B)",
                fi.stored_bytes
            );
            assert!(fi.codec.starts_with("fd01_td01"));
            assert!(
                fi.stored_bytes < f0.stored_bytes,
                "frame {step} delta {}B should beat keyframe {}B",
                fi.stored_bytes,
                f0.stored_bytes
            );
            frame_hashes.push(fi.media_hash);
        }

        db.flush().unwrap();
    }

    // Restart DB and verify 100% bit-for-bit equality across all formats + 5-frame delta chain!
    {
        let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let dec_rgb = db2
            .get_raw_image_lossless(&rgb_hash, 256 * 256)
            .unwrap()
            .expect("rgb8 persisted");
        assert_eq!(dec_rgb.width, 256);
        assert_eq!(dec_rgb.height, 256);
        assert_eq!(dec_rgb.format, PixelFormat::Rgb8);
        assert_eq!(dec_rgb.pixels, rgb);

        let dec_depth = db2
            .get_raw_image_lossless(&depth_hash, 256 * 256)
            .unwrap()
            .expect("gray16 persisted");
        assert_eq!(dec_depth.format, PixelFormat::Gray16);
        assert_eq!(dec_depth.pixels, depth16);

        for (step, h) in frame_hashes.iter().enumerate() {
            let dec = db2
                .get_raw_image_lossless(h, 256 * 256)
                .unwrap()
                .expect("frame persisted");
            assert_eq!(dec.width, 256);
            assert_eq!(dec.height, 256);
            assert_eq!(dec.format, PixelFormat::Rgba8);
            assert_eq!(
                dec.pixels, frames[step],
                "bit-exact pixel mismatch on frame {step} after restart"
            );
        }

        let scrub = db2.verify_integrity().unwrap();
        assert!(
            scrub.is_healthy(),
            "VERIFY INTEGRITY failed on TI01/FD01 lossless images: {:?}",
            scrub.corruptions_found
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Test 4: Live HTTP API (`POST/GET /api/v1/blobs`, `POST/GET /api/v1/media/image`,
/// `/api/v1/stats` compression report, RBAC read-only role gets 403 on POST, `Idempotency-Key` replay)!
#[test]
fn test_4_live_http_api_blobs_images_stats_rbac_and_idempotency() {
    let dir = temp_dir("http_api");
    let mut cfg = DbConfig::new(&dir);
    cfg.compression_profile = CompressionProfile::MaxRatio;
    cfg.api_keys = vec!["admin_key_v06".to_string()];
    let db = TrajectDb::open(cfg).unwrap();

    // Configure least-privilege RBAC roles: read-only reader & non-admin writer
    db.create_role(RoleDef {
        role_name: "reader_ro".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::new(),
        api_key: Some("reader_key_v06".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_role(RoleDef {
        role_name: "ingestor_rw".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::new(),
        api_key: Some("writer_key_v06".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let server = spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = server.addr.clone();

    // 4a. Unauthenticated requests -> 401
    let payload = b"{\"trace\":\"agent_run\",\"tokens\":4096,\"payload\":\"repeated_structured_json\"}\n"
        .repeat(400);
    let blob_body = format!(r#"{{"data_b64":"{}"}}"#, base64_encode(&payload));
    let (st, _, _) = http_req(&addr, "POST", "/api/v1/blobs", &[], blob_body.as_bytes());
    assert_eq!(st, 401);

    // 4b. Read-only role gets 403 on POST /api/v1/blobs and POST /api/v1/media/image
    let (st, _, _) = http_req(
        &addr,
        "POST",
        "/api/v1/blobs",
        &[("X-Api-Key", "reader_key_v06")],
        blob_body.as_bytes(),
    );
    assert_eq!(st, 403, "read-only role must receive 403 on POST /api/v1/blobs");

    let img_px0 = synthetic_ui_rgba(64, 64);
    let img_body0 = format!(
        r#"{{"width":64,"height":64,"pixel_format":"rgba8","pixels_b64":"{}"}}"#,
        base64_encode(&img_px0)
    );
    let (st, _, _) = http_req(
        &addr,
        "POST",
        "/api/v1/media/image",
        &[("X-Api-Key", "reader_key_v06")],
        img_body0.as_bytes(),
    );
    assert_eq!(st, 403, "read-only role must receive 403 on POST /api/v1/media/image");

    // 4c. Writer POST /api/v1/blobs + Idempotency-Key replay!
    let (st, hdrs1, resp1) = http_req(
        &addr,
        "POST",
        "/api/v1/blobs",
        &[
            ("X-Api-Key", "writer_key_v06"),
            ("Idempotency-Key", "idem-blob-001"),
        ],
        blob_body.as_bytes(),
    );
    assert_eq!(st, 201, "POST /api/v1/blobs failed: {}", String::from_utf8_lossy(&resp1));
    assert!(!hdrs1.iter().any(|(k, _)| k == "x-idempotency-replayed"));
    let v1 = json::parse(std::str::from_utf8(&resp1).unwrap()).unwrap();
    let blob_hash = v1.get("blob_hash").and_then(|v| v.as_str()).unwrap().to_string();
    assert_eq!(blob_hash.len(), 64);
    assert_eq!(v1.get("raw_bytes").and_then(|v| v.as_i64()), Some(payload.len() as i64));
    assert!(v1.get("compression_ratio").and_then(|v| v.as_f64()).unwrap() > 5.0);

    // Replay with same Idempotency-Key -> cached response with X-Idempotency-Replayed: true
    let (st, hdrs2, resp2) = http_req(
        &addr,
        "POST",
        "/api/v1/blobs",
        &[
            ("X-Api-Key", "writer_key_v06"),
            ("Idempotency-Key", "idem-blob-001"),
        ],
        blob_body.as_bytes(),
    );
    assert_eq!(st, 201);
    assert!(
        hdrs2
            .iter()
            .any(|(k, v)| k == "x-idempotency-replayed" && v == "true"),
        "expected X-Idempotency-Replayed header on blob retry"
    );
    assert_eq!(resp1, resp2);

    // 4d. Read-only role GET /api/v1/blobs/{hash} (JSON & ?raw=1) + 404 on missing hash
    let (st, _, get_json_body) = http_req(
        &addr,
        "GET",
        &format!("/api/v1/blobs/{blob_hash}"),
        &[("X-Api-Key", "reader_key_v06")],
        &[],
    );
    assert_eq!(st, 200);
    let gj = json::parse(std::str::from_utf8(&get_json_body).unwrap()).unwrap();
    assert_eq!(gj.get("blob_hash").and_then(|v| v.as_str()), Some(blob_hash.as_str()));
    assert_eq!(gj.get("raw_bytes").and_then(|v| v.as_i64()), Some(payload.len() as i64));
    let dec_b64 = base64_decode(gj.get("data_b64").and_then(|v| v.as_str()).unwrap()).unwrap();
    assert_eq!(dec_b64, payload);

    let (st, _, get_raw_body) = http_req(
        &addr,
        "GET",
        &format!("/api/v1/blobs/{blob_hash}?raw=1"),
        &[("X-Api-Key", "reader_key_v06")],
        &[],
    );
    assert_eq!(st, 200);
    assert_eq!(get_raw_body, payload);

    let missing = "00".repeat(32);
    let (st, _, _) = http_req(
        &addr,
        "GET",
        &format!("/api/v1/blobs/{missing}"),
        &[("X-Api-Key", "reader_key_v06")],
        &[],
    );
    assert_eq!(st, 404);

    // 4e. Writer POST /api/v1/media/image (keyframe + delta frame + Idempotency-Key) & reader GET
    let (st, _, img_resp0) = http_req(
        &addr,
        "POST",
        "/api/v1/media/image",
        &[
            ("X-Api-Key", "writer_key_v06"),
            ("Idempotency-Key", "idem-img-001"),
        ],
        img_body0.as_bytes(),
    );
    assert_eq!(st, 201, "POST /api/v1/media/image failed: {}", String::from_utf8_lossy(&img_resp0));
    let iv0 = json::parse(std::str::from_utf8(&img_resp0).unwrap()).unwrap();
    let h0 = iv0.get("media_hash").and_then(|v| v.as_str()).unwrap().to_string();
    assert_eq!(iv0.get("is_delta").and_then(|v| v.as_bool()), Some(false));

    // Replay with Idempotency-Key
    let (st, ihdrs_rep, img_resp0_rep) = http_req(
        &addr,
        "POST",
        "/api/v1/media/image",
        &[
            ("X-Api-Key", "writer_key_v06"),
            ("Idempotency-Key", "idem-img-001"),
        ],
        img_body0.as_bytes(),
    );
    assert_eq!(st, 201);
    assert!(ihdrs_rep
        .iter()
        .any(|(k, v)| k == "x-idempotency-replayed" && v == "true"));
    assert_eq!(img_resp0, img_resp0_rep);

    // Second frame referencing prev_frame_hash -> stored as delta
    let mut img_px1 = img_px0.clone();
    for y in 20..28 {
        for x in 20..28 {
            let off = (y * 64 + x) * 4;
            img_px1[off] ^= 0x5A;
        }
    }
    let img_body1 = format!(
        r#"{{"width":64,"height":64,"pixel_format":"rgba8","pixels_b64":"{}","prev_frame_hash":"{h0}"}}"#,
        base64_encode(&img_px1)
    );
    let (st, _, img_resp1) = http_req(
        &addr,
        "POST",
        "/api/v1/media/image",
        &[("X-Api-Key", "writer_key_v06")],
        img_body1.as_bytes(),
    );
    assert_eq!(st, 201);
    let iv1 = json::parse(std::str::from_utf8(&img_resp1).unwrap()).unwrap();
    let h1 = iv1.get("media_hash").and_then(|v| v.as_str()).unwrap().to_string();
    assert_eq!(iv1.get("is_delta").and_then(|v| v.as_bool()), Some(true));

    // Reader GET /api/v1/media/image/{h1} reconstructs delta bit-exact!
    let (st, _, get_img1) = http_req(
        &addr,
        "GET",
        &format!("/api/v1/media/image/{h1}"),
        &[("X-Api-Key", "reader_key_v06")],
        &[],
    );
    assert_eq!(st, 200);
    let gi1 = json::parse(std::str::from_utf8(&get_img1).unwrap()).unwrap();
    assert_eq!(gi1.get("width").and_then(|v| v.as_i64()), Some(64));
    assert_eq!(gi1.get("height").and_then(|v| v.as_i64()), Some(64));
    assert_eq!(gi1.get("pixel_format").and_then(|v| v.as_str()), Some("rgba8"));
    let dec_px1 = base64_decode(gi1.get("pixels_b64").and_then(|v| v.as_str()).unwrap()).unwrap();
    assert_eq!(dec_px1, img_px1);

    let (st, _, _) = http_req(
        &addr,
        "GET",
        &format!("/api/v1/media/image/{missing}"),
        &[("X-Api-Key", "reader_key_v06")],
        &[],
    );
    assert_eq!(st, 404);

    // 4f. Admin GET /api/v1/stats compression breakdown report
    let (st, _, stats_body) = http_req(
        &addr,
        "GET",
        "/api/v1/stats",
        &[("X-Api-Key", "admin_key_v06")],
        &[],
    );
    assert_eq!(st, 200);
    let sj = json::parse(std::str::from_utf8(&stats_body).unwrap()).unwrap();
    assert_eq!(
        sj.get("compression_profile").and_then(|v| v.as_str()),
        Some("max_ratio")
    );
    let codecs = sj
        .get("supported_codecs")
        .and_then(|v| v.as_array())
        .expect("supported_codecs array in /api/v1/stats");
    let codec_names: Vec<&str> = codecs
        .iter()
        .filter_map(JsonValue::as_str)
        .collect();
    for required in ["lz_rans", "fsst", "chimp128", "ycocg_r_png", "fastcdc", "frame_delta_td01"] {
        assert!(
            codec_names.contains(&required),
            "missing codec '{required}' in /api/v1/stats supported_codecs: {codec_names:?}"
        );
    }
    assert!(sj.get("merkle_dedup_ratio").and_then(|v| v.as_f64()).is_some());
    assert!(sj.get("vector_raw_bytes").and_then(|v| v.as_i64()).is_some());
    assert!(sj.get("vector_compressed_bytes").and_then(|v| v.as_i64()).is_some());

    server.stop();
    let _ = fs::remove_dir_all(&dir);
}
