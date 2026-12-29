// End-to-End Verification Suite for the TrajectDB C++20 Header-Only RAII SDK (`trajectdb_edge.hpp`).
// Exercises EVERY v1.10.0 Edge capability directly against compiled `libtrajectdb`.

#include "trajectdb_edge.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <atomic>
#include <filesystem>
#include <functional>
#include <thread>
#include <fstream>
#include <iostream>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace {

void require(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "[FAIL] " << msg << "\n";
        std::exit(1);
    }
}

bool contains_bytes(std::span<const std::byte> haystack, std::string_view needle) {
    if (needle.empty() || haystack.size() < needle.size()) return false;
    const auto* h = reinterpret_cast<const char*>(haystack.data());
    std::string_view hv(h, haystack.size());
    return hv.find(needle) != std::string_view::npos;
}

std::vector<std::byte> read_file_bytes(const std::filesystem::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    require(ifs.good(), "failed to open file for inspection");
    std::vector<char> raw((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    std::vector<std::byte> out(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        out[i] = static_cast<std::byte>(static_cast<unsigned char>(raw[i]));
    }
    return out;
}

// A temporary directory of this process. Two Rust tests compile and run this file at the same time.
std::filesystem::path process_temp_dir(const char* name) {
#ifdef _WIN32
    const auto pid = static_cast<unsigned long long>(GetCurrentProcessId());
#else
    const auto pid = static_cast<unsigned long long>(::getpid());
#endif
    return std::filesystem::temp_directory_path() / (std::string(name) + "_" + std::to_string(pid));
}

// Runs right before this binary publishes a snapshot with link(), so a test can act at that point.
std::function<void(const char* to)> before_link;

}  // namespace

#ifndef _WIN32
#ifndef __THROW
#define __THROW
#endif
extern "C" int link(const char* from, const char* to) __THROW {
    if (before_link) before_link(to);
    return ::linkat(AT_FDCWD, from, AT_FDCWD, to, 0);
}
#endif

int main() {
    using namespace trajectdb;

    // 1. Version, entropy seeding, move-only RAII semantics & closed-handle guard
    std::string_view ver = EdgeDb::version();
    require(ver.ends_with("-edge"), "version must end with -edge");

    std::array<std::byte, 32> seed{};
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<std::byte>(0xA5u ^ i);
    require(EdgeDb::seed_entropy(seed).has_value(), "seed_entropy(32B) must succeed");

    auto db_res = EdgeDb::open();
    require(db_res.has_value(), "EdgeDb::open() must succeed");
    EdgeDb db = std::move(db_res.value());
    EdgeDb moved_db = std::move(db);
    require(!db.is_open(), "moved-from EdgeDb must not be open");
    require(moved_db.is_open(), "moved-to EdgeDb must be open");
    require(!db.stats().has_value() && db.stats().error().code == ErrorCode::ClosedHandle,
            "moved-from EdgeDb must return ClosedHandle error");

    // 2. XChaCha20-Poly1305 encryption (`TEDE` v1), fail-closed restore, and passphrase KDF
    std::array<std::byte, 32> key{};
    std::array<std::byte, 32> wrong_key{};
    for (size_t i = 0; i < 32; ++i) {
        key[i] = static_cast<std::byte>(0x10u + i);
        wrong_key[i] = static_cast<std::byte>(0xF0u - i);
    }
    require(!moved_db.is_encrypted().value(), "fresh DB must start unencrypted");
    require(moved_db.set_encryption_key(key).has_value(), "set_encryption_key(32B) must succeed");
    require(moved_db.is_encrypted().value(), "DB must report encrypted");

    // Merkle-DAG multi-turn conversation dedup, FastCDC blobs, XOR frames, sensors, memory, SQL
    std::vector<Message> msgs = {
        {"system", "You are an embedded robotics control agent."},
        {"user", "CPP20_SECRET_CANARY_9911_INSPECT_JOINT_TORQUE"},
    };
    auto m1 = moved_db.ingest_messages("cpp-tr-1", msgs, "phi-4-mini", "sp-cpp-1");
    require(m1.has_value(), "ingest_messages turn 1 must succeed");
    msgs.push_back({"assistant", "Torque nominal on all 6 joints."});
    auto m2 = moved_db.ingest_messages("cpp-tr-1", msgs, "phi-4-mini", "sp-cpp-2");
    require(m2.has_value(), "ingest_messages turn 2 must succeed");
    require(m2.value().find("\"reused_prefix_turns\":2") != std::string::npos,
            "Merkle prefix dedup must reuse 2 prefix turns");

    std::string blob_str = "CPP20_BLOB_FASTCDC_PAYLOAD_XYZ";
    std::span<const std::byte> blob_span(
        reinterpret_cast<const std::byte*>(blob_str.data()), blob_str.size()
    );
    auto blob_hash = moved_db.put_blob(blob_span);
    require(blob_hash.has_value() && blob_hash.value().size() == 64, "put_blob must return 64-hex hash");
    auto blob_rt = moved_db.get_blob(blob_hash.value());
    require(blob_rt.has_value() && blob_rt.value().size() == blob_str.size(), "get_blob roundtrip");

    std::vector<std::byte> frame_buf(64 * 4, std::byte{0x42});
    auto f_hash = moved_db.put_frame(frame_buf, 8, 8);
    require(f_hash.has_value(), "put_frame must succeed");
    auto f_rt = moved_db.get_frame(f_hash.value());
    require(f_rt.has_value() && f_rt.value() == frame_buf, "get_frame must be bit-exact");

    std::array<float, 6> imu_vals{0.1f, -0.2f, 9.81f, 0.01f, 0.02f, -0.01f};
    require(moved_db.ingest_sensor_frame("ep-cpp", 1000, "imu", imu_vals).has_value(),
            "ingest_sensor_frame must succeed");
    require(moved_db.remember("mem-cpp", "robot-1", "CPP20_MEMORY_CANARY_8822", 1000, 0.9f).has_value(),
            "remember must succeed");

    // 3. FWHT 4-bit RaBitQ vector search
    std::array<float, 16> v1{1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0};
    std::array<float, 16> v2{0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0};
    require(moved_db.upsert_vector("vec-a", v1, "cpp-ns", "navigation map").has_value(), "upsert vec-a");
    require(moved_db.upsert_vector("vec-b", v2, "cpp-ns", "audio command").has_value(), "upsert vec-b");
    auto rq = moved_db.search_vectors_rabitq4(v1, 2, "cpp-ns", "cosine");
    require(rq.has_value() && rq.value().find("\"id\":\"vec-a\"") != std::string::npos,
            "search_vectors_rabitq4 must find vec-a");

    // Save encrypted `TEDE` v1 snapshot & verify zero plaintext leak + fail-closed restore
    auto snap_res = moved_db.save_snapshot();
    require(snap_res.has_value(), "save_snapshot must succeed");
    const auto& snap = snap_res.value();
    require(snap.size() > 48 &&
                std::to_integer<char>(snap[0]) == 'T' &&
                std::to_integer<char>(snap[1]) == 'E' &&
                std::to_integer<char>(snap[2]) == 'D' &&
                std::to_integer<char>(snap[3]) == 'E',
            "encrypted snapshot must begin with TEDE");
    require(!contains_bytes(snap, "CPP20_SECRET_CANARY_9911"), "TEDE snapshot must leak 0 prompt canaries");
    require(!contains_bytes(snap, "CPP20_MEMORY_CANARY_8822"), "TEDE snapshot must leak 0 memory canaries");

    require(!EdgeDb::open_snapshot(snap).has_value(), "opening TEDE without key must fail closed");
    require(!EdgeDb::open_snapshot_encrypted(snap, wrong_key).has_value(),
            "opening TEDE with wrong key must fail closed");

    auto restored_res = EdgeDb::open_snapshot_encrypted(snap, key);
    require(restored_res.has_value(), "opening TEDE with correct 32B key must succeed");
    EdgeDb restored = std::move(restored_res.value());
    auto sql_res = restored.query_sql("SELECT COUNT(*) FROM spans");
    require(sql_res.has_value() && sql_res.value().find("[2]") != std::string::npos,
            "SQL COUNT(*) on restored encrypted DB must equal 2");

    // Passphrase KDF check
    std::string salt_str = "cpp20-salt-16bytes";
    std::span<const std::byte> salt_span(
        reinterpret_cast<const std::byte*>(salt_str.data()), salt_str.size()
    );
    require(restored.set_encryption_passphrase("cpp20-strong-passphrase", salt_span).has_value(),
            "set_encryption_passphrase must succeed");

    // 4. Crash-safe persistent encrypted `.tedge` + `.tedge.wal` + flush_wal + reopen
    auto unique_ns = std::chrono::steady_clock::now().time_since_epoch().count();
    auto tmp_dir = std::filesystem::temp_directory_path() /
        ("trajectdb_cpp20_e2e_test_" + std::to_string(unique_ns));
    std::filesystem::remove_all(tmp_dir);
    std::filesystem::create_directories(tmp_dir);
    auto db_path = tmp_dir / "robot_edge.tedge";
    {
        auto p_res = EdgeDb::open_persistent_encrypted(db_path.string(), key, false, 0);
        require(p_res.has_value(), "open_persistent_encrypted must succeed");
        EdgeDb pdb = std::move(p_res.value());
        require(pdb.remember("m-wal", "u1", "CPP20_DISK_WAL_CANARY_5544", 2000, 0.95f).has_value(),
                "persistent WAL write must succeed");
        require(pdb.flush_wal().has_value(), "flush_wal must succeed");
        auto wal_disk = read_file_bytes(db_path.string() + ".wal");
        require(wal_disk.size() > 16, "encrypted .tedge.wal must be written to disk");
        require(!contains_bytes(wal_disk, "CPP20_DISK_WAL_CANARY_5544"),
                "encrypted TEWE WAL on disk must leak 0 plaintext canaries");
    }
    {
        auto reopen_res = EdgeDb::open_persistent_encrypted(db_path.string(), key, false, 0);
        require(reopen_res.has_value(), "reopening encrypted persistent DB must succeed");
        EdgeDb reopened = std::move(reopen_res.value());
        auto rec = reopened.recall_memory("u1", "CPP20_DISK_WAL_CANARY_5544", 3);
        require(rec.has_value() && rec.value().find("m-wal") != std::string::npos,
                "WAL frame must survive close & encrypted reopen");
        require(reopened.checkpoint().has_value(), "checkpoint must succeed");
    }
    std::filesystem::remove_all(tmp_dir);

    // 5. Prolly-Tree O(d log N) sync between two EdgeDb instances
    EdgeDb peer_a = EdgeDb::open().value();
    EdgeDb peer_b = EdgeDb::open().value();
    require(peer_a.remember("pm-1", "fleet", "Prolly sync C++20 test", 1000, 0.8f).has_value(), "seed peer_a");
    auto sum_a = peer_a.prolly_summary_json().value();
    auto root_a = detail::extract_json_string(sum_a, "root_hash").value();
    auto ch_a = peer_a.prolly_children_json("[\"" + root_a + "\"]").value();
    require(ch_a.find("mem:pm-1") != std::string::npos, "prolly_children_json must expose mem:pm-1");
    auto entry_objs = detail::split_json_array_objects(ch_a, "entries");
    require(!entry_objs.empty(), "prolly_children_json must return leaf entries");
    std::string keys_json = "[";
    for (size_t i = 0; i < entry_objs.size(); ++i) {
        if (i > 0) keys_json.push_back(',');
        auto k = detail::extract_json_string(entry_objs[i], "key").value();
        keys_json += detail::json_escape(k);
    }
    keys_json.push_back(']');
    auto delta_json = peer_a.build_delta_for_keys_json(keys_json).value();
    auto apply_res = peer_b.apply_sync_delta_json(delta_json).value();
    require(apply_res.find("\"memories_inserted\":1") != std::string::npos,
            "apply_sync_delta_json must insert 1 memory");
    auto sum_b = peer_b.prolly_summary_json().value();
    require(detail::extract_json_string(sum_b, "root_hash").value() == root_a,
            "Prolly root hashes must converge identically");

    require(peer_a.ingest_messages("a", std::array{Message{"user", "robot A"}}).has_value(), "seed offline A");
    require(peer_b.ingest_messages("b", std::array{Message{"user", "robot B"}}).has_value(), "seed offline B");
    auto page = peer_a.build_sync_delta(peer_b.sync_manifest().value()).value();
    require(page.find("\"has_more\":false") != std::string::npos, "one complete sync page");
    auto page_result = peer_b.apply_sync_delta_json(page).value();
    require(page_result.find("\"spans_inserted\":1") != std::string::npos, "offline A reaches B");

    // 6. Context-Compaction DAG Ledger & dropped-entity forensics
    auto t0 = peer_a.compaction_record_json(
        R"({"trace_id":"cpp-comp","role":"system","content":"NEVER disable CRC32C checks."})"
    ).value();
    auto t0_h = detail::extract_json_string(t0, "turn_hash").value();
    auto t1 = peer_a.compaction_record_json(
        R"({"trace_id":"cpp-comp","parent_hash":")" + t0_h +
        R"(","role":"user","content":"Fix E0597 in src/storage/wal.rs timeout 500ms","tool_name":"fs_read"})"
    ).value();
    auto t1_h = detail::extract_json_string(t1, "turn_hash").value();
    auto s1 = peer_a.compaction_record_json(
        R"({"trace_id":"cpp-comp","parent_hash":")" + t0_h +
        R"(","role":"system","content":"[Summary] Fixed src/storage/wal.rs."})"
    ).value();
    auto s1_h = detail::extract_json_string(s1, "turn_hash").value();
    auto edge = peer_a.compaction_record_json(
        R"({"kind":"edge","trace_id":"cpp-comp","compaction_seq":1,"pre_compaction_head":")" + t1_h +
        R"(","compacted_turn_hashes":[")" + t1_h + R"("],"summary_node_hash":")" + s1_h +
        R"(","strategy":"sliding_summary"})"
    );
    require(edge.has_value(), "compaction edge record must succeed");
    auto reh_full = peer_a.compaction_rehydrate_json("cpp-comp", "full_lossless").value();
    require(reh_full.find("E0597") != std::string::npos, "full_lossless rehydration must recover E0597");
    auto ana = peer_a.compaction_analyze_json("cpp-comp").value();
    require(ana.find("\"compaction_count\":1") != std::string::npos, "analyze must report 1 compaction");

    // 7. Encrypted Shadow-Mode Flight-Data Recorder (`TDFR` v1 clips, anti-rollback, nack/ack)
    EdgeDb fdb = EdgeDb::open().value();
    require(fdb.set_encryption_key(key).has_value(), "encrypt flight DB");
    require(fdb.flight_configure(128 * 1024, 15000).has_value(), "flight_configure");
    std::string policy_v1 =
        R"({"policy_id":"cpp-veh","version":1,"fleet_id":"fleet-cpp","vehicle_or_node_id":"vin-cpp-01",)"
        R"("max_ring_bytes":131072,"max_ring_duration_ms":15000,"rules":[)"
        R"({"rule_id":"p0_override","priority":0,"pre_trigger_ms":2000,"post_trigger_ms":500,)"
        R"("cooldown_ms":100,"max_clips_per_hour":60,)"
        R"("condition":{"type":"human_steering_override","min_torque_nm":4.0}}]})";
    require(fdb.flight_deploy_policy_json(policy_v1).has_value(), "deploy policy v1");
    require(!fdb.flight_deploy_policy_json(policy_v1).has_value(), "duplicate policy v1 must fail anti-rollback");

    require(fdb.flight_ingest_frame_text(1000, "camera:0", "CPP20_TDFR_CANARY_7741", {{"ego_speed_mps", 18.5}}).has_value(),
            "ingest pre-trigger camera frame");
    auto trig = fdb.flight_ingest_frame_text(1500, "can_bus", "override_event", {{"steering_torque_nm", 7.2}});
    require(trig.has_value() && trig.value().find("\"triggered\":true") != std::string::npos,
            "P0 steering override must trigger");
    require(fdb.flight_ingest_frame_text(2200, "camera:0", "post_trigger").has_value(), "post-trigger frame");
    require(fdb.flight_flush_clips().has_value(), "flush flight clips");

    auto clips = fdb.flight_drain_clips(1024 * 1024).value();
    require(clips.size() == 1, "must drain 1 encrypted TDFR clip");
    const auto& clip = clips[0];
    require(clip.encrypted && clip.priority == 0 && clip.primary_rule_id == "p0_override",
            "drained clip must be encrypted P0 p0_override");
    require(clip.tdfr_bytes.size() > 80 &&
                std::to_integer<char>(clip.tdfr_bytes[0]) == 'T' &&
                std::to_integer<char>(clip.tdfr_bytes[1]) == 'D' &&
                std::to_integer<char>(clip.tdfr_bytes[2]) == 'F' &&
                std::to_integer<char>(clip.tdfr_bytes[3]) == 'R',
            "drained clip bytes must begin with TDFR");
    require(!contains_bytes(clip.tdfr_bytes, "CPP20_TDFR_CANARY_7741"),
            "encrypted TDFR clip must leak 0 plaintext canaries");

    // NACK retry -> re-drain -> idempotent ACK
    require(fdb.flight_nack_clip(clip.clip_id).value(), "nack must re-enqueue clip");
    auto retry_clips = fdb.flight_drain_clips(1024 * 1024).value();
    require(retry_clips.size() == 1 && retry_clips[0].clip_id == clip.clip_id, "retry drain must return same clip");
    require(fdb.flight_ack_clip(clip.clip_id).value(), "first ack must return true");
    require(!fdb.flight_ack_clip(clip.clip_id).value(), "second ack must be idempotent (false)");

    // Reject bad telemetry before any ring, clip budget, vector or memory mutation.
    EdgeDb sensor = EdgeDb::open().value();
    const float nan = std::numeric_limits<float>::quiet_NaN();
    const float inf = std::numeric_limits<float>::infinity();
    size_t invalid_failures = 0;
    auto invalid = [&](const Result<std::string>& r, const char* op) {
        if (r || r.error().code != ErrorCode::InvalidArgument) {
            ++invalid_failures;
            std::cerr << "expected InvalidArgument for " << op << ": "
                      << (r ? r.value() : r.error().message) << "\n";
        }
    };
    invalid(sensor.ingest_sensor_frame("bad", 1, "imu", std::array{nan, 1.f}), "sensor NaN");
    invalid(sensor.ingest_sensor_frame("bad", 2, "imu", std::array{inf}), "sensor Inf");
    invalid(sensor.remember("m", "u", "bad importance", 1, nan), "importance");
    invalid(sensor.remember("m", "u", "bad embedding", 1, .5f, std::array{1.f, nan}), "embedding");
    for (float bad : {nan, inf, -inf}) {
        std::array v{bad, 1.f};
        invalid(sensor.upsert_vector("bad", v), "upsert_vector");
        invalid(sensor.search_vectors(v), "search_vectors");
        invalid(sensor.search_vectors_rabitq4(v), "search_vectors_rabitq4");
        invalid(sensor.hybrid_search("test", v), "hybrid_search");
    }
    require(sensor.set_encryption_key(key).has_value(), "encrypt TTC DB");
    require(sensor.flight_configure(128 * 1024, 15000).has_value(), "TTC configure");
    require(sensor.flight_deploy_policy_json(
        R"({"policy_id":"ttc","version":1,"fleet_id":"fleet-cpp","vehicle_or_node_id":"vin-cpp-02",)"
        R"("max_ring_bytes":131072,"max_ring_duration_ms":15000,"rules":[)"
        R"({"rule_id":"fcw","priority":0,"pre_trigger_ms":2000,"post_trigger_ms":500,)"
        R"("condition":{"type":"time_to_collision_below","max_ttc_s":1.5}}]})").has_value(), "TTC policy");
    auto before = sensor.flight_stats().value();
    for (auto [name, bad] : {std::pair{"ttc_s", inf}, std::pair{"ttc_s", nan}, std::pair{"distance", -inf}}) {
        invalid(sensor.flight_ingest_frame_text(1000, "lidar", "scan", {{name, bad}}), "text metric");
        invalid(sensor.flight_ingest_frame(1000, "lidar", blob_span, {{name, bad}}), "binary metric");
    }
    auto after = sensor.flight_stats().value();
    require(sensor.ingest_sensor_frame("good", 3, "imu", std::array{0.f, 1.5f, -2.25f}).has_value(),
            "finite sensors");
    const auto good = sensor.get_sensor_frames("good").value();
    require(good.find("[0.0,1.5,-2.25]") != std::string::npos || good.find("[0,1.5,-2.25]") != std::string::npos,
            "finite sensors unchanged");
    auto no_fire = sensor.flight_ingest_frame_text(4000, "lidar", "scan", {{"ttc_s", 5.0}});
    require(no_fire && no_fire.value().find("\"triggered\":false") != std::string::npos, "TTC 5 does not fire");
    auto fire = sensor.flight_ingest_frame_text(6000, "lidar", "scan", {{"ttc_s", 0.5}});
    require(fire && fire.value().find("\"triggered\":true") != std::string::npos, "TTC 0.5 fires");
    std::cout << "finite sensors, steering and TTC controls passed\n";
    require(invalid_failures == 0, "non-finite inputs must be rejected");
    require(after == before, "rejected frames leave recorder and suppression counters unchanged");
    require(sensor.get_sensor_frames("bad").value() == R"({"frames":[]})", "no bad samples stored");
    require(!sensor.exec_json(R"({"op":"ingest_sensor_frame","episode_id":"bad","modality":"imu","values":[1e39]})"),
            "C ABI rejects f32 overflow");
    require(!sensor.exec_json(R"({"op":"search_vectors","vector":[1e39]})"), "C ABI rejects query overflow");

    // 7. Format-level-2 passphrase snapshot & persistent open with generated salt
    {
        namespace fs = std::filesystem;
        const fs::path pass_dir = process_temp_dir("tdb_cpp_passphrase_open_test");
        std::error_code ec;
        fs::remove_all(pass_dir, ec);
        fs::create_directories(pass_dir);
        const std::string p1 = (pass_dir / "rekeyed.tedge").string();
        const std::string p2 = (pass_dir / "fresh_pass.tedge").string();
        try {
            {
                auto db = EdgeDb::open_persistent(p1).value();
                require(db.ingest_span_json(R"({"trace_id":"11111111111111111111111111111111","span_id":"s1","name":"before_rekey"})").has_value(),
                        "ingest before rekey");
                require(db.set_format_level(2).has_value(), "set format level 2");
                require(db.set_encryption_passphrase_generated_salt("correct-passphrase-1").has_value(),
                        "set generated-salt passphrase");
                require(db.ingest_span_json(R"({"trace_id":"11111111111111111111111111111111","span_id":"s2","name":"after_rekey_wal"})").has_value(),
                        "ingest after rekey into WAL");
                require(db.flush_wal().has_value(), "flush WAL");
                auto snap = db.save_snapshot().value();
                auto snap_ok = EdgeDb::open_snapshot_with_passphrase(snap, "correct-passphrase-1");
                require(snap_ok.has_value(), "open_snapshot_with_passphrase must succeed");
                require(!EdgeDb::open_snapshot_with_passphrase(snap, "wrong-passphrase").has_value(),
                        "open_snapshot_with_passphrase must fail with wrong passphrase");
            }
            require(!EdgeDb::open_persistent(p1).has_value(), "keyless open must refuse encrypted file");
            require(!EdgeDb::open_persistent_passphrase(p1, "wrong-passphrase").has_value(),
                    "wrong passphrase must fail persistent open");
            {
                auto reopened = EdgeDb::open_persistent_passphrase(p1, "correct-passphrase-1").value();
                require(reopened.is_encrypted().value(), "reopened passphrase DB must be encrypted");
                require(reopened.format_level().value() == 2, "reopened DB must retain format level 2");
                auto q = reopened.query_sql("SELECT name FROM spans").value();
                require(q.find("before_rekey") != std::string::npos, "must retain pre-rekey row");
                require(q.find("after_rekey_wal") != std::string::npos, "must replay post-rekey WAL row");
                require(reopened.ingest_span_json(R"({"trace_id":"11111111111111111111111111111111","span_id":"s3","name":"after_reopen_ckpt"})").has_value(),
                        "ingest after reopen");
                require(reopened.checkpoint().has_value(), "checkpoint must preserve KDF block");
            }
            {
                auto reopened2 = EdgeDb::open_persistent_passphrase(p1, "correct-passphrase-1").value();
                auto q = reopened2.query_sql("SELECT name FROM spans").value();
                require(q.find("after_reopen_ckpt") != std::string::npos,
                        "passphrase reopen after checkpoint must succeed and preserve KDF block");
            }
            {
                auto fresh = EdgeDb::open_persistent_passphrase(p2, "fresh-pass-2").value();
                require(fresh.ingest_span_json(R"({"trace_id":"22222222222222222222222222222222","span_id":"f1","name":"fresh_row"})").has_value(),
                        "fresh passphrase persistent ingest");
                require(fresh.flush_wal().has_value(), "fresh passphrase flush");
            }
            {
                auto fresh_reopen = EdgeDb::open_persistent_passphrase(p2, "fresh-pass-2").value();
                auto q = fresh_reopen.query_sql("SELECT name FROM spans").value();
                require(q.find("fresh_row") != std::string::npos, "fresh passphrase persistent reopen must recover row");
            }
        } catch (...) {
            fs::remove_all(pass_dir, ec);
            throw;
        }
        fs::remove_all(pass_dir, ec);
    }

    // 10. Verify documented C/C++ contracts: plaintext format level 2 writes TEDW\x02 WAL header,
    //     and higher-priority flight clip eviction causes NACK of an evicted in-flight clip to return false.
    {
        namespace fs = std::filesystem;
        std::error_code ec;
        auto contract_dir = process_temp_dir("trajectdb_cpp_contract_test");
        fs::remove_all(contract_dir, ec);
        fs::create_directories(contract_dir, ec);
        const auto lvl2_path = (contract_dir / "plain_lvl2.tedge").string();
        try {
            {
                auto db = EdgeDb::open_persistent(lvl2_path).value();
                require(db.set_format_level(2).has_value(), "plaintext set_format_level(2)");
                require(
                    db.ingest_span_json(R"({"trace_id":"33333333333333333333333333333333","span_id":"l2","name":"lvl2"})")
                        .has_value(),
                    "plaintext lvl2 ingest"
                );
                require(db.flush_wal().has_value(), "plaintext lvl2 flush_wal");
            }
            std::ifstream wal_in(lvl2_path + ".wal", std::ios::binary);
            char hdr[5] = {};
            wal_in.read(hdr, 5);
            require(wal_in.gcount() == 5, "level 2 plaintext WAL must have >= 5 bytes");
            require(
                hdr[0] == 'T' && hdr[1] == 'E' && hdr[2] == 'D' && hdr[3] == 'W' && hdr[4] == 2,
                "level 2 plaintext WAL header must be TEDW\\x02"
            );

            // Flight recorder higher-priority eviction of an in-flight lower-priority clip.
            auto fdb = EdgeDb::open().value();
            const std::string evict_policy = R"({
                "policy_id": "evict-p0-over-p2",
                "version": 1,
                "fleet_id": "fleet-cpp",
                "vehicle_or_node_id": "node-cpp",
                "max_ring_bytes": 1048576,
                "max_ring_duration_ms": 60000,
                "max_frozen_clips": 1,
                "rules": [
                    {
                        "rule_id": "p2_minor",
                        "priority": 2,
                        "pre_trigger_ms": 1000,
                        "post_trigger_ms": 500,
                        "cooldown_ms": 0,
                        "max_clips_per_hour": 100,
                        "condition": {"type": "metric_threshold", "metric": "minor", "op": ">", "value": 0.5}
                    },
                    {
                        "rule_id": "p0_crit",
                        "priority": 0,
                        "pre_trigger_ms": 1000,
                        "post_trigger_ms": 500,
                        "cooldown_ms": 0,
                        "max_clips_per_hour": 100,
                        "condition": {"type": "metric_threshold", "metric": "crit", "op": ">", "value": 0.5}
                    }
                ]
            })";
            require(fdb.flight_deploy_policy_json(evict_policy).has_value(), "deploy eviction policy");
            require(
                fdb.flight_ingest_frame_json(R"({"timestamp_ms":1000,"modality":"imu","payload_text":"p2","metrics":{"minor":1.0}})")
                    .has_value(),
                "ingest p2 frame"
            );
            require(fdb.flight_flush_clips().has_value(), "seal p2 clip");
            auto drained_p2 = fdb.flight_drain_clips(1024 * 1024).value();
            require(drained_p2.size() == 1 && drained_p2[0].priority == 2, "drain p2 clip");

            require(
                fdb.flight_ingest_frame_json(R"({"timestamp_ms":3000,"modality":"imu","payload_text":"p0","metrics":{"crit":1.0}})")
                    .has_value(),
                "ingest p0 frame"
            );
            require(fdb.flight_flush_clips().has_value(), "seal p0 clip (evicts in-flight p2)");
            auto nack_p2 = fdb.flight_nack_clip(drained_p2[0].clip_id).value();
            require(!nack_p2, "NACK of evicted in-flight P2 clip returns false (0)");
            auto fstats = fdb.flight_stats().value();
            require(
                fstats.find("\"clips_evicted_low_priority\":1") != std::string::npos,
                "flight_stats must report clips_evicted_low_priority == 1"
            );
        } catch (...) {
            fs::remove_all(contract_dir, ec);
            throw;
        }
        fs::remove_all(contract_dir, ec);
    }


    // 11. Hardened open_persistent_passphrase — fail-closed inspection errors,
    //     orphan WAL rejection, max_snapshot_bytes bound, and non-clobbering concurrent creation.
    {
        namespace fs = std::filesystem;
        std::error_code ec;
        auto open_dir = process_temp_dir("trajectdb_cpp_open_test");
        fs::remove_all(open_dir, ec);
        fs::create_directories(open_dir, ec);
        try {
            // 11a. Orphan .wal without snapshot fails closed and preserves the WAL bytes.
            const auto orphan_base = (open_dir / "orphan.tedge").string();
            const auto orphan_wal = orphan_base + ".wal";
            {
                std::ofstream out(orphan_wal, std::ios::binary);
                out << "ORPHAN_WAL_SENTINEL";
            }
            auto orphan_res = EdgeDb::open_persistent_passphrase(orphan_base, "pass-orphan");
            require(!orphan_res && orphan_res.error().code == ErrorCode::OpenFailed,
                    "orphan WAL without snapshot must fail closed with OpenFailed");
            require(!fs::exists(orphan_base), "orphan WAL rejection must not create snapshot file");
            {
                std::ifstream in(orphan_wal, std::ios::binary);
                std::string contents((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
                require(contents == "ORPHAN_WAL_SENTINEL", "orphan WAL must remain untouched");
            }

            // 11b. Non-ENOENT filesystem inspection failure (path under regular file -> ENOTDIR) fails closed.
            const auto not_dir_file = (open_dir / "not_a_dir").string();
            {
                std::ofstream out(not_dir_file, std::ios::binary);
                out << "file";
            }
            auto inspect_res = EdgeDb::open_persistent_passphrase(not_dir_file + "/child.tedge", "pass-err");
            require(!inspect_res && inspect_res.error().code == ErrorCode::IoFailed,
                    "non-ENOENT path inspection error must fail closed with IoFailed");

            // 11c. Existing snapshot larger than max_snapshot_bytes is rejected before full read.
            const auto big_path = (open_dir / "bounded.tedge").string();
            {
                auto db = EdgeDb::open_persistent_passphrase(big_path, "pass-bound").value();
                require(db.ingest_span_json(R"({"trace_id":"44444444444444444444444444444444","span_id":"b1","name":"bounded_row"})").has_value(),
                        "bounded ingest");
                require(db.checkpoint().has_value(), "bounded checkpoint");
            }
            auto bound_err = EdgeDb::open_persistent_passphrase(big_path, "pass-bound", false, 0, 16);
            require(!bound_err && bound_err.error().code == ErrorCode::IoFailed,
                    "snapshot exceeding max_snapshot_bytes must fail closed with IoFailed");

            // 11e. An empty WAL beside a database the engine has opened before is no interrupted first
            //      open: its snapshot is missing.
            fs::remove(big_path);
            fs::resize_file(big_path + ".wal", 0);
            require(!EdgeDb::open_persistent_passphrase(big_path, "pass-bound"),
                    "a missing snapshot must not be replaced by a new empty database");

#ifndef _WIN32
            // 11f. Another writer tries to add a WAL at the very moment the new snapshot is published.
            const auto late_path = (open_dir / "late_wal.tedge").string();
            const auto sentinel_path = (open_dir / "wal_sentinel").string();
            { std::ofstream(sentinel_path, std::ios::binary) << "ORPHAN_WAL_SENTINEL"; }
            int attempts = 0;
            int added = 0;
            before_link = [&](const char* to) {
                if (to != late_path) return;
                ++attempts;
                if (::linkat(AT_FDCWD, sentinel_path.c_str(), AT_FDCWD, (late_path + ".wal").c_str(), 0) == 0) ++added;
            };
            {
                auto db = EdgeDb::open_persistent_passphrase(late_path, "pass-late");
                before_link = nullptr;
                require(attempts == 1, "the snapshot must be published exactly once");
                require(added == 0, "no foreign WAL may be added while the snapshot is published");
                require(db.has_value(), "the new database must open");
            }

            // 11g. An empty WAL left by an interrupted first open does not block creation. A linked
            //      database keeps its WAL beside the target: while the target is away, opening fails and
            //      must not leave a WAL beside the link that would hide the real one later.
            const auto volume = open_dir / "volume";
            const auto linked_path = (open_dir / "linked.tedge").string();
            fs::create_directory(volume);
            fs::create_symlink(volume / "real.tedge", linked_path);
            { std::ofstream(volume / "real.tedge.wal", std::ios::binary); }
            {
                auto db = EdgeDb::open_persistent_passphrase((volume / "real.tedge").string(), "pass-link").value();
                require(db.ingest_span_json(R"({"trace_id":"77777777777777777777777777777777","span_id":"l1","name":"linked_row"})").has_value(),
                        "linked ingest");
                require(db.flush_wal().has_value(), "linked flush");
            }
            fs::rename(volume, open_dir / "volume_away");
            require(!EdgeDb::open_persistent_passphrase(linked_path, "pass-link"), "missing link target must fail");
            require(!fs::exists(linked_path + ".wal"), "no WAL may be created beside a link");
            fs::rename(open_dir / "volume_away", volume);
            {
                auto db = EdgeDb::open_persistent_passphrase(linked_path, "pass-link").value();
                auto rows = db.query_sql("SELECT COUNT(*) FROM spans WHERE name = 'linked_row'").value();
                require(rows.find("[1]") != std::string::npos, "rows in the target's WAL must be visible again");
            }
#endif

            // 11d. Concurrent creation race with different passphrases: winner persists, loser never overwrites.
            const auto race_path = (open_dir / "race.tedge").string();
            std::atomic<int> ready{0};
            std::atomic<bool> go{false};
            std::string winner_pass;
            std::mutex win_mu;
            int wins = 0;
            int losses = 0;
            auto worker = [&](const std::string& pass, const std::string& span_name) {
                ready.fetch_add(1);
                while (!go.load()) {
                    std::this_thread::yield();
                }
                auto res = EdgeDb::open_persistent_passphrase(race_path, pass);
                std::lock_guard<std::mutex> lk(win_mu);
                if (res.has_value()) {
                    ++wins;
                    winner_pass = pass;
                    require(res.value().ingest_span_json(
                        std::string(R"({"trace_id":"55555555555555555555555555555555","span_id":"r1","name":")") +
                        span_name + R"("})"
                    ).has_value(), "winner ingest");
                    require(res.value().flush_wal().has_value(), "winner flush");
                } else {
                    ++losses;
                }
            };
            std::thread t1(worker, "race-pass-alpha", "alpha_row");
            std::thread t2(worker, "race-pass-beta", "beta_row");
            while (ready.load() < 2) {
                std::this_thread::yield();
            }
            go.store(true);
            t1.join();
            t2.join();
            require(wins == 1 && losses == 1, "concurrent creators with distinct passphrases must have 1 winner and 1 loser");
            const std::string loser_pass = (winner_pass == "race-pass-alpha") ? "race-pass-beta" : "race-pass-alpha";
            const std::string expected_row = (winner_pass == "race-pass-alpha") ? "alpha_row" : "beta_row";
            require(!EdgeDb::open_persistent_passphrase(race_path, loser_pass).has_value(),
                    "loser passphrase must not unlock winner snapshot");
            auto reopened_winner = EdgeDb::open_persistent_passphrase(race_path, winner_pass).value();
            auto wq = reopened_winner.query_sql("SELECT name FROM spans").value();
            require(wq.find(expected_row) != std::string::npos,
                    "winner data must survive concurrent creation race intact");
        } catch (...) {
            fs::remove_all(open_dir, ec);
            throw;
        }
        fs::remove_all(open_dir, ec);
    }

    std::cout << "ALL_CPP20_EDGE_E2E_PASSED version=" << ver
              << " tdfr_bytes=" << clip.tdfr_bytes.size() << "\n";
    return 0;
}
