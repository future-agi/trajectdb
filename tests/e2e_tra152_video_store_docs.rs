//! TRA-152: the robotics guide must say that the video GOP store keeps raw streams in
//! process memory, reloads every `.vgop` file in full at open, and enforces the ingest
//! caps that the engine defines. The figures are pinned to the engine constants so a
//! cap change cannot silently leave the guide stale. The synthetic slice benchmark must
//! state the slice count it runs and check that it validated every clip.

use std::fs;

#[test]
fn tra152_robotics_guide_states_video_store_ram_and_caps() {
    let guide = fs::read_to_string("docs/guides/robotics-and-multimodal.md")
        .expect("read docs/guides/robotics-and-multimodal.md");
    // The acceptance check is line-based: one line must name video and both byte caps.
    let line = guide
        .lines()
        .find(|l| {
            l.to_ascii_lowercase().contains("video") && l.contains("128 MiB") && l.contains("512 MiB")
        })
        .expect("robotics guide must state the video store caps on one line");
    for needle in [
        "in process memory",
        ".vgop",
        "in full",
        "checked only at ingest, not while loading",
        "64 MiB",
        "64 tracks",
        "32 MiB",
        "413",
    ] {
        assert!(line.contains(needle), "video store line must mention '{needle}': {line}");
    }

    let engine = fs::read_to_string("src/engine.rs").expect("read src/engine.rs");
    for constant in [
        "const MAX_VIDEO_TRACK_RAW_BYTES: usize = 64 * 1024 * 1024;",
        "const MAX_VIDEO_TRACKS_PER_TENANT: usize = 64;",
        "const MAX_VIDEO_BYTES_PER_TENANT: usize = 128 * 1024 * 1024;",
        "const MAX_VIDEO_BYTES_GLOBAL: usize = 512 * 1024 * 1024;",
        "const MAX_VIDEO_SLICE_OUTPUT_BYTES: usize = 32 * 1024 * 1024;",
    ] {
        assert!(
            engine.contains(constant),
            "update the video store line in docs/guides/robotics-and-multimodal.md when changing: {constant}"
        );
    }
    let routes = fs::read_to_string("src/server/routes.rs").expect("read src/server/routes.rs");
    assert!(
        routes.contains("const MAX_HTTP_VIDEO_BODY_BYTES: usize = 32 * 1024 * 1024;"),
        "update the video store line in docs/guides/robotics-and-multimodal.md when changing the HTTP video body limit"
    );
}

/// The eight-camera slice benchmark must describe the number of timed slices it actually
/// runs and check that it validated every clip of every slice.
#[test]
fn tra152_video_bench_states_and_checks_its_clip_count() {
    let bench = fs::read_to_string("examples/bench_v110_video_spatial_4d.rs")
        .expect("read examples/bench_v110_video_spatial_4d.rs");
    let iters = bench
        .lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix("let slice_iters = ")?
                .strip_suffix("usize;")
        })
        .expect("bench must define slice_iters");
    let claim = format!("+ {iters} synchronized 8-camera");
    assert!(
        bench.contains(claim.as_str()),
        "bench docs must state the {iters} timed slices that it runs"
    );
    assert!(
        bench.contains("let expected_clips = slice_iters * specs.len();")
            && bench.contains("assert_eq!(total_clips_validated, expected_clips);"),
        "bench must check that it validated every clip of every slice"
    );

    let guide = fs::read_to_string("docs/guides/robotics-and-multimodal.md")
        .expect("read docs/guides/robotics-and-multimodal.md");
    assert!(
        guide.contains("### Video track storage {#video-track-storage}"),
        "robotics guide must keep the video track storage section that the benchmark page links"
    );
}
