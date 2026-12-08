// End-to-End Verification Suite for the TrajectDB C++20 Header-Only RAII SDK (`trajectdb_edge.hpp`).
// Exercises EVERY v1.10.0 Edge capability directly against compiled `libtrajectdb`.

#include "trajectdb_edge.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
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

}  // namespace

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
    auto tmp_dir = std::filesystem::temp_directory_path() / "trajectdb_cpp20_e2e_test";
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
        R"({"policy_id":"cpp-fsd","version":1,"fleet_id":"fleet-cpp","vehicle_or_node_id":"vin-cpp-01",)"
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

    std::cout << "ALL_CPP20_EDGE_E2E_PASSED version=" << ver
              << " tdfr_bytes=" << clip.tdfr_bytes.size() << "\n";
    return 0;
}
