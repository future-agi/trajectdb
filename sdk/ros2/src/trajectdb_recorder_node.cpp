// TrajectDB ROS 2 (`rclcpp`) C++20 Encrypted Shadow-Mode Flight-Data Recorder Node (v1.10.0)
//
// Builds natively inside a ROS 2 Humble / Jazzy `colcon build` workspace (when compiled with
// `-DTRAJECTDB_HAS_RCLCPP=1`) AND compiles & self-tests cleanly on non-ROS2 hosts (when compiled
// with `-DTRAJECTDB_ROS2_STANDALONE_TEST=1`).
//
// Subscribes to robotics/AV topics:
//   - IMU          (`sensor_msgs::msg::Imu`         -> `/imu/data`)
//   - Odometry     (`nav_msgs::msg::Odometry`       -> `/odom`)
//   - Camera       (`sensor_msgs::msg::Image`       -> `/camera/front/image_raw`)
//   - LiDAR        (`sensor_msgs::msg::PointCloud2` -> `/lidar/points`)
//   - Disengagement(`std_msgs::msg::String`         -> `/safety/disengagement`)
//   - OTA Policy   (`std_msgs::msg::String`         -> `/fleet/ota_trigger_policy`)
//
// Persists telemetry into an XChaCha20-Poly1305 encrypted `.tedge` + `.tedge.wal` (`TEWE` v1),
// evaluates versioned OTA fleet trigger policies inline with anti-rollback enforcement,
// drains priority-ordered encrypted `TDFR` v1 clips (`P0` before `P1..P255`), and flushes
// crash-safe `.tedge.wal` periodically.

#include "trajectdb_edge.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#ifdef TRAJECTDB_HAS_RCLCPP
#include <nav_msgs/msg/odometry.hpp>
#include <rclcpp/rclcpp.hpp>
#include <sensor_msgs/msg/image.hpp>
#include <sensor_msgs/msg/imu.hpp>
#include <sensor_msgs/msg/point_cloud2.hpp>
#include <std_msgs/msg/string.hpp>
#include <std_msgs/msg/u_int8_multi_array.hpp>
#endif

namespace trajectdb::ros2 {

struct ImuSample {
    double accel_x = 0.0;
    double accel_y = 0.0;
    double accel_z = 9.81;
    double gyro_x = 0.0;
    double gyro_y = 0.0;
    double gyro_z = 0.0;
};

struct OdometrySample {
    double pos_x = 0.0;
    double pos_y = 0.0;
    double pos_z = 0.0;
    double vel_x = 0.0;
    double vel_y = 0.0;
    double yaw_rate_rps = 0.0;
};

struct RecorderConfig {
    std::string db_path = "/tmp/trajectdb_ros2_flight.tedge";
    /// Optional 64-char hex key for programmatic/standalone callers (immediately volatile-zeroized
    /// and cleared from `cfg_` after opening the DB; NEVER exposed as a ROS 2 parameter).
    std::string encryption_key_hex;
    /// Optional path to a sealed key file containing a 64-char hex 256-bit key (preferred on robots).
    std::string encryption_key_file;
    /// Environment variable name holding a 64-char hex 256-bit key (fallback if `encryption_key_file` empty).
    std::string encryption_key_env = "TRAJECTDB_ENCRYPTION_KEY_HEX";
    std::string episode_id = "ros2_mission_0";
    std::string fleet_id = "fleet-ros2";
    std::string robot_id = "robot-001";
    size_t max_ring_bytes = 32 * 1024 * 1024;
    int64_t max_ring_duration_ms = 30'000;
    bool wal_sync = false;
    size_t wal_checkpoint_threshold_bytes = 0;
    size_t max_store_bytes = 256 * 1024 * 1024;
    size_t upload_budget_bytes = 2 * 1024 * 1024;
    std::string initial_policy_json;
    bool allow_plaintext = false;
    std::chrono::milliseconds upload_ack_timeout{30'000};
};

namespace detail_ros2 {

// Use the node clock for uninitialised or out-of-domain sensor stamps. A
// device clock jump must not advance the ring beyond the node's flush clock.
inline int64_t sensor_time_ms(int64_t stamp, int64_t now) {
    constexpr int64_t tolerance = 1'000;
    return stamp > 0 && stamp >= now - tolerance && stamp <= now + tolerance ? stamp : now;
}

// ROS strings may contain arbitrary bytes. Keep valid UTF-8, including
// supplementary characters, and replace malformed bytes before JSON encoding.
inline std::string reason_text(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (size_t i = 0; i < input.size();) {
        const auto lead = static_cast<unsigned char>(input[i]);
        size_t width = 0;
        if (lead < 0x80) width = 1;
        else if (lead >= 0xC2 && lead <= 0xDF) width = 2;
        else if (lead >= 0xE0 && lead <= 0xEF) width = 3;
        else if (lead >= 0xF0 && lead <= 0xF4) width = 4;
        bool valid = width != 0 && input.size() - i >= width;
        for (size_t j = 1; valid && j < width; ++j) {
            const auto b = static_cast<unsigned char>(input[i + j]);
            valid = (b & 0xC0) == 0x80;
            if (j == 1 && ((lead == 0xE0 && b < 0xA0) || (lead == 0xED && b >= 0xA0) ||
                           (lead == 0xF0 && b < 0x90) || (lead == 0xF4 && b >= 0x90))) {
                valid = false;
            }
        }
        if (valid) {
            out.append(input.substr(i, width));
            i += width;
        } else {
            out += "\xEF\xBF\xBD";
            ++i;
        }
    }
    return out;
}

struct ZeroizeStringGuard {
    std::string value;
    ~ZeroizeStringGuard() {
        if (!value.empty()) {
            trajectdb::detail::volatile_zeroize(value.data(), value.size());
            value.clear();
        }
    }
};

inline std::string trim_ascii(std::string_view sv) {
    size_t start = 0;
    while (start < sv.size() && (sv[start] == ' ' || sv[start] == '\t' || sv[start] == '\n' || sv[start] == '\r')) {
        ++start;
    }
    size_t end = sv.size();
    while (end > start && (sv[end - 1] == ' ' || sv[end - 1] == '\t' || sv[end - 1] == '\n' || sv[end - 1] == '\r')) {
        --end;
    }
    return std::string(sv.substr(start, end - start));
}

inline Result<std::string> resolve_encryption_key_hex(const RecorderConfig& cfg) {
    if (!cfg.encryption_key_hex.empty()) {
        return trim_ascii(cfg.encryption_key_hex);
    }
    if (!cfg.encryption_key_file.empty()) {
        std::ifstream ifs(cfg.encryption_key_file, std::ios::binary);
        if (!ifs.good()) {
            return EdgeError{
                ErrorCode::IoFailed,
                "failed to open sealed encryption_key_file: " + cfg.encryption_key_file
            };
        }
        std::array<char, 256> buf{};
        ifs.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const auto n = static_cast<size_t>(ifs.gcount());
        std::string trimmed = trim_ascii(std::string_view(buf.data(), n));
        trajectdb::detail::volatile_zeroize(buf.data(), buf.size());
        if (trimmed.size() != 64) {
            trajectdb::detail::volatile_zeroize(trimmed.data(), trimmed.size());
            return EdgeError{
                ErrorCode::InvalidArgument,
                "sealed encryption_key_file must contain exactly 64 hex characters"
            };
        }
        return trimmed;
    }
    if (!cfg.encryption_key_env.empty()) {
        if (const char* env_val = std::getenv(cfg.encryption_key_env.c_str());
            env_val != nullptr && env_val[0] != '\0') {
            std::string trimmed = trim_ascii(env_val);
            if (trimmed.size() != 64) {
                trajectdb::detail::volatile_zeroize(trimmed.data(), trimmed.size());
                return EdgeError{
                    ErrorCode::InvalidArgument,
                    "encryption key environment variable must contain exactly 64 hex characters"
                };
            }
            return trimmed;
        }
    }
    return std::string{};
}

}  // namespace detail_ros2

/// Production robotics flight-recorder core wrapping `trajectdb::EdgeDb`.
/// Internally thread-safe so multi-threaded `rclcpp` callback groups can ingest IMU, odometry,
/// camera, LiDAR, disengagement, and OTA policy updates concurrently.
class TrajectDbRecorderCore {
public:
    static Result<std::unique_ptr<TrajectDbRecorderCore>> create(const RecorderConfig& cfg) {
        if (cfg.max_ring_bytes == 0) {
            return EdgeError{ErrorCode::InvalidArgument, "max_ring_bytes must be > 0"};
        }
        if (cfg.max_ring_duration_ms <= 0) {
            return EdgeError{ErrorCode::InvalidArgument, "max_ring_duration_ms must be > 0"};
        }
        if (cfg.upload_budget_bytes == 0) {
            return EdgeError{ErrorCode::InvalidArgument, "upload_budget_bytes must be > 0"};
        }

        if (cfg.upload_ack_timeout.count() <= 0) {
            return EdgeError{ErrorCode::InvalidArgument, "upload_ack_timeout_ms must be > 0"};
        }
        auto key_res = detail_ros2::resolve_encryption_key_hex(cfg);
        if (!key_res) return key_res.error();
        detail_ros2::ZeroizeStringGuard key_guard{std::move(key_res.value())};

        if (key_guard.value.empty() && (!cfg.allow_plaintext || !cfg.encryption_key_hex.empty())) {
            return EdgeError{ErrorCode::InvalidArgument,
                             "a recorder key is required unless allow_plaintext is explicitly enabled"};
        }
        Result<EdgeDb> db_res = key_guard.value.empty()
            ? EdgeDb::open_persistent(cfg.db_path, cfg.wal_sync, cfg.wal_checkpoint_threshold_bytes)
            : EdgeDb::open_persistent_encrypted(
                  cfg.db_path,
                  key_guard.value,
                  cfg.wal_sync,
                  cfg.wal_checkpoint_threshold_bytes
              );
        // Volatile-zeroize key material immediately after opening the DB (also guarded on Drop).
        if (!key_guard.value.empty()) {
            detail::volatile_zeroize(key_guard.value.data(), key_guard.value.size());
            key_guard.value.clear();
        }
        if (!db_res) return db_res.error();

        EdgeDb db = std::move(db_res.value());
        auto budget = db.enable_wal(true, cfg.wal_sync, std::nullopt, cfg.max_store_bytes);
        if (!budget) return budget.error();
        auto stored = db.flight_stats();
        if (!stored) return stored.error();
        if (!detail::extract_json_i64(stored.value(), "active_policy_version")) {
            auto fc = db.flight_configure(cfg.max_ring_bytes, cfg.max_ring_duration_ms);
            if (!fc) return fc.error();
        }

        if (!cfg.initial_policy_json.empty()) {
            auto pol = db.flight_deploy_policy_json(cfg.initial_policy_json);
            if (!pol) {
                // A persistent recorder may have a newer OTA policy than the startup parameter.
                if (pol.error().message.find("anti-rollback") == std::string::npos) return pol.error();
                auto state = db.flight_stats();
                if (!state || !detail::extract_json_i64(state.value(), "active_policy_version")) {
                    return pol.error();
                }
            }
        }

        // Scrub any plaintext key from stored config so `cfg_` NEVER retains secret key bytes!
        RecorderConfig sanitized_cfg = cfg;
        if (!sanitized_cfg.encryption_key_hex.empty()) {
            detail::volatile_zeroize(
                sanitized_cfg.encryption_key_hex.data(),
                sanitized_cfg.encryption_key_hex.size()
            );
            sanitized_cfg.encryption_key_hex.clear();
            sanitized_cfg.encryption_key_hex.shrink_to_fit();
        }

        return std::unique_ptr<TrajectDbRecorderCore>(
            new TrajectDbRecorderCore(std::move(sanitized_cfg), std::move(db))
        );
    }

    [[nodiscard]] Result<void> install_ota_policy(std::string_view policy_json) {
        std::lock_guard<std::mutex> lk(mu_);
        return db_.flight_deploy_policy_json(policy_json);
    }

    [[nodiscard]] Result<std::string> on_imu(int64_t timestamp_ms, const ImuSample& sample) {
        std::lock_guard<std::mutex> lk(mu_);
        if (!std::isfinite(sample.accel_x) || !std::isfinite(sample.accel_y) || !std::isfinite(sample.accel_z) ||
            !std::isfinite(sample.gyro_x) || !std::isfinite(sample.gyro_y) || !std::isfinite(sample.gyro_z)) {
            return detail::non_finite("imu");
        }
        const std::array<float, 6> vec{
            static_cast<float>(sample.accel_x),
            static_cast<float>(sample.accel_y),
            static_cast<float>(sample.accel_z),
            static_cast<float>(sample.gyro_x),
            static_cast<float>(sample.gyro_y),
            static_cast<float>(sample.gyro_z),
        };
        auto sensor_rc = db_.ingest_sensor_frame(
            cfg_.episode_id,
            static_cast<uint64_t>(std::max<int64_t>(0, timestamp_ms)),
            "imu",
            vec
        );
        // Capacity errors still allow a recorder event. Invalid samples must
        // stop before formatting the payload or ingesting a flight frame.
        if (!sensor_rc && sensor_rc.error().code == ErrorCode::InvalidArgument) {
            return sensor_rc.error();
        }
        const double accel_mag = std::sqrt(
            sample.accel_x * sample.accel_x +
            sample.accel_y * sample.accel_y +
            sample.accel_z * sample.accel_z
        );
        const std::string payload =
            "imu:" + detail::format_number(sample.accel_x) + "," +
            detail::format_number(sample.accel_y) + "," +
            detail::format_number(sample.accel_z);
        auto recorded = db_.flight_ingest_frame_text(
            timestamp_ms,
            "imu",
            payload,
            {
                {"imu_accel_mag_mps2", accel_mag},
                {"imu_accel_x", sample.accel_x},
                {"imu_gyro_z", sample.gyro_z},
            }
        );
        if (!recorded) return recorded.error();
        if (!sensor_rc) return sensor_rc.error();
        return recorded;
    }

    [[nodiscard]] Result<std::string> on_odometry(
        int64_t timestamp_ms,
        const OdometrySample& odom
    ) {
        std::lock_guard<std::mutex> lk(mu_);
        const double speed = std::hypot(odom.vel_x, odom.vel_y);
        if (!std::isfinite(odom.pos_x) || !std::isfinite(odom.pos_y) || !std::isfinite(odom.pos_z) ||
            !std::isfinite(odom.vel_x) || !std::isfinite(odom.vel_y) || !std::isfinite(odom.yaw_rate_rps) ||
            !std::isfinite(speed)) {
            return detail::non_finite("odometry");
        }
        const std::string payload =
            "odom:" + detail::format_number(odom.pos_x) + "," +
            detail::format_number(odom.pos_y) + ",v=" + detail::format_number(speed);
        return db_.flight_ingest_frame_text(
            timestamp_ms,
            "can_bus",
            payload,
            {
                {"ego_speed_mps", speed},
                {"yaw_rate_rps", odom.yaw_rate_rps},
            }
        );
    }

    [[nodiscard]] Result<std::string> on_camera_frame(
        int64_t timestamp_ms,
        uint8_t camera_id,
        uint32_t width,
        uint32_t height,
        std::span<const std::byte> image_bytes,
        std::string_view format = "rgba8"
    ) {
        std::lock_guard<std::mutex> lk(mu_);
        auto recorded = db_.flight_ingest_frame(
            timestamp_ms,
            "camera:" + std::to_string(camera_id),
            image_bytes,
            {
                {"camera_width", static_cast<double>(width)},
                {"camera_height", static_cast<double>(height)},
            },
            camera_id
        );
        if (!image_bytes.empty() && width > 0 && height > 0) {
            auto f_res = db_.put_frame(image_bytes, width, height, last_camera_hash_[camera_id], format);
            if (!recorded) return recorded.error();
            if (!f_res) return f_res.error();
            last_camera_hash_[camera_id] = f_res.value();
        }
        return recorded;
    }

    [[nodiscard]] Result<std::string> on_lidar_scan(
        int64_t timestamp_ms,
        std::span<const std::byte> pointcloud_bytes,
        double min_obstacle_dist_m,
        double ttc_s
    ) {
        std::lock_guard<std::mutex> lk(mu_);
        return db_.flight_ingest_frame(
            timestamp_ms,
            "lidar",
            pointcloud_bytes,
            {
                {"min_obstacle_dist_m", min_obstacle_dist_m},
                {"ttc_s", ttc_s},
            }
        );
    }

    [[nodiscard]] Result<std::string> on_shadow_policy_output(
        int64_t timestamp_ms,
        double l2_divergence,
        std::string_view action_summary
    ) {
        std::lock_guard<std::mutex> lk(mu_);
        return db_.flight_ingest_frame_text(
            timestamp_ms,
            "shadow_policy_output",
            action_summary,
            {{"shadow_l2_divergence", l2_divergence}}
        );
    }

    [[nodiscard]] Result<std::string> on_disengagement(
        int64_t timestamp_ms,
        double steering_torque_nm,
        double brake_decel_mps2,
        std::string_view reason
    ) {
        std::lock_guard<std::mutex> lk(mu_);
        if (!std::isfinite(steering_torque_nm)) return detail::non_finite("steering_torque_nm");
        if (!std::isfinite(brake_decel_mps2)) return detail::non_finite("brake_decel_mps2");
        const auto text = detail_ros2::reason_text(reason);
        const std::string span_json =
            "{\"span_id\":\"disengage_" + std::to_string(timestamp_ms) +
            "\",\"trace_id\":" + detail::json_escape(cfg_.episode_id) +
            ",\"name\":\"safety.disengagement\",\"kind\":\"event\",\"status\":\"error\","
            "\"error_message\":" + detail::json_escape(text) +
            ",\"timestamp_ms\":" + std::to_string(std::max<int64_t>(0, timestamp_ms)) + "}";
        auto sp_res = db_.ingest_span_json(span_json);
        auto recorded = db_.flight_ingest_frame_text(
            timestamp_ms,
            "can_bus",
            text,
            {
                {"steering_torque_nm", steering_torque_nm},
                {"brake_decel_mps2", brake_decel_mps2},
            }
        );
        if (!recorded) return recorded.error();
        if (!sp_res) return sp_res.error();
        return recorded;
    }

    [[nodiscard]] Result<void> periodic_flush(int64_t now_ms) {
        std::lock_guard<std::mutex> lk(mu_);
        auto elapsed = db_.flight_close_completed_clips(now_ms);
        auto flushed = db_.flush_wal();
        if (!elapsed) return elapsed.error();
        return flushed;
    }

    [[nodiscard]] Result<void> flush_clips_and_wal() {
        std::lock_guard<std::mutex> lk(mu_);
        auto fl = db_.flight_flush_clips();
        if (!fl) return fl.error();
        return db_.flush_wal();
    }

    using Clock = std::chrono::steady_clock;

    [[nodiscard]] Result<size_t> requeue_expired(Clock::time_point now) {
        std::lock_guard<std::mutex> lk(mu_);
        size_t count = 0;
        for (auto it = in_flight_.begin(); it != in_flight_.end();) {
            if (now - it->second < cfg_.upload_ack_timeout) {
                ++it;
                continue;
            }
            auto returned = db_.flight_nack_clip(it->first);
            if (!returned) return returned.error();
            if (returned.value()) ++count;
            it = in_flight_.erase(it);
        }
        return count;
    }

    [[nodiscard]] Result<std::vector<FlightClip>> drain_encrypted_clips(size_t max_bytes) {
        std::lock_guard<std::mutex> lk(mu_);
        auto clips = db_.flight_drain_clips(max_bytes);
        if (!clips || max_bytes == 0) return clips;
        if (clips.value().empty()) {
            auto state = db_.flight_stats();
            if (!state) return state.error();
            const auto queued = detail::extract_json_i64(state.value(), "upload_queue_bytes").value_or(0);
            // When nothing fits, each remaining clip is larger than the
            // previous budget. Doubling can therefore select at most one.
            constexpr size_t max_clip_bytes = 128 * 1024 * 1024;
            while (clips.value().empty() && max_bytes < max_clip_bytes &&
                   queued > static_cast<int64_t>(max_bytes)) {
                max_bytes = std::min(max_clip_bytes, max_bytes * 2);
                clips = db_.flight_drain_clips(max_bytes);
                if (!clips) return clips.error();
            }
        }
        const auto now = Clock::now();
        for (const auto& clip : clips.value()) in_flight_[clip.clip_id] = now;
        return clips;
    }

    [[nodiscard]] Result<bool> ack_clip(std::string_view clip_id) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = in_flight_.find(clip_id);
        if (it == in_flight_.end()) return false;
        auto result = db_.flight_ack_clip(clip_id);
        if (result) in_flight_.erase(it);
        return result;
    }

    [[nodiscard]] Result<bool> nack_clip(std::string_view clip_id) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = in_flight_.find(clip_id);
        if (it == in_flight_.end()) return false;
        auto result = db_.flight_nack_clip(clip_id);
        if (result) in_flight_.erase(it);
        return result;
    }

    [[nodiscard]] Result<bool> is_encrypted() const { return db_.is_encrypted(); }

    /// Drain clips and ACK each clip ONLY when `upload_fn(clip)` confirms delivery (`true`);
    /// automatically NACKs and re-enqueues on `false` or exception to allow a retry.
    [[nodiscard]] Result<size_t> drain_and_deliver_clips(
        size_t max_bytes,
        const std::function<bool(const FlightClip&)>& upload_fn
    ) {
        auto drained = drain_encrypted_clips(max_bytes);
        if (!drained) return drained.error();
        size_t confirmed = 0;
        for (const auto& clip : drained.value()) {
            bool ok = false;
            try {
                ok = upload_fn && upload_fn(clip);
            } catch (...) {
                ok = false;
            }
            if (ok) {
                auto ack = ack_clip(clip.clip_id);
                if (ack && ack.value()) {
                    ++confirmed;
                }
            } else {
                (void)nack_clip(clip.clip_id);
            }
        }
        return confirmed;
    }

    [[nodiscard]] bool has_plaintext_key_in_config() const noexcept {
        return !cfg_.encryption_key_hex.empty();
    }

    [[nodiscard]] Result<std::string> checkpoint() {
        std::lock_guard<std::mutex> lk(mu_);
        return db_.checkpoint();
    }

    [[nodiscard]] Result<std::string> flight_stats() {
        std::lock_guard<std::mutex> lk(mu_);
        return db_.flight_stats();
    }

    [[nodiscard]] Result<std::string> query_sql(std::string_view sql) {
        std::lock_guard<std::mutex> lk(mu_);
        return db_.query_sql(sql);
    }

private:
    TrajectDbRecorderCore(RecorderConfig cfg, EdgeDb db)
        : cfg_(std::move(cfg)), db_(std::move(db)) {}

    RecorderConfig cfg_;
    EdgeDb db_;
    std::map<uint8_t, std::string> last_camera_hash_;
    std::map<std::string, Clock::time_point, std::less<>> in_flight_;
    std::mutex mu_;
};

#ifdef TRAJECTDB_HAS_RCLCPP

/// Production ROS 2 `rclcpp::Node` subscribing to IMU, odometry, camera, LiDAR, disengagement,
/// and OTA fleet trigger policy topics while draining encrypted `TDFR` v1 clips and flushing
/// crash-safe `.tedge.wal` frames on timers.
class TrajectDbRecorderNode : public rclcpp::Node {
public:
    explicit TrajectDbRecorderNode(const rclcpp::NodeOptions& options = rclcpp::NodeOptions())
        : Node("trajectdb_recorder_node", options) {
        RecorderConfig cfg;
        cfg.db_path = declare_parameter<std::string>("db_path", "/var/lib/trajectdb/robot.tedge");
        // Security: NEVER expose plaintext encryption keys via ROS 2 parameters (readable over DDS).
        // Load key material from a sealed file or process environment variable & zeroize immediately.
        cfg.encryption_key_file = declare_parameter<std::string>("encryption_key_file", "");
        cfg.encryption_key_env =
            declare_parameter<std::string>("encryption_key_env", "TRAJECTDB_ENCRYPTION_KEY_HEX");
        cfg.allow_plaintext = declare_parameter<bool>("allow_plaintext", false);
        allow_plaintext_ = cfg.allow_plaintext;
        cfg.upload_ack_timeout = std::chrono::milliseconds(
            declare_parameter<int64_t>("upload_ack_timeout_ms", 30'000));
        cfg.episode_id = declare_parameter<std::string>("episode_id", "ros2_live");
        cfg.fleet_id = declare_parameter<std::string>("fleet_id", "fleet-ros2");
        cfg.robot_id = declare_parameter<std::string>("robot_id", "robot-001");

        const int64_t raw_ring_bytes =
            declare_parameter<int64_t>("max_ring_bytes", 32 * 1024 * 1024);
        if (raw_ring_bytes <= 0) {
            throw std::invalid_argument("max_ring_bytes parameter must be > 0");
        }
        cfg.max_ring_bytes = static_cast<size_t>(raw_ring_bytes);

        const int64_t raw_ring_duration_ms =
            declare_parameter<int64_t>("max_ring_duration_ms", 30'000);
        if (raw_ring_duration_ms <= 0) {
            throw std::invalid_argument("max_ring_duration_ms parameter must be > 0");
        }
        cfg.max_ring_duration_ms = raw_ring_duration_ms;

        cfg.wal_sync = declare_parameter<bool>("wal_sync", false);
        const auto checkpoint = declare_parameter<int64_t>("wal_checkpoint_threshold_bytes", 0);
        const auto limit = declare_parameter<int64_t>("max_store_bytes", 256 * 1024 * 1024);
        if (checkpoint < 0 || limit <= 0 || limit > 256 * 1024 * 1024) {
            throw std::invalid_argument("invalid checkpoint threshold or max_store_bytes");
        }
        cfg.wal_checkpoint_threshold_bytes = static_cast<size_t>(checkpoint);
        cfg.max_store_bytes = static_cast<size_t>(limit);

        const int64_t raw_upload_budget =
            declare_parameter<int64_t>("upload_budget_bytes", 2 * 1024 * 1024);
        if (raw_upload_budget <= 0) {
            throw std::invalid_argument("upload_budget_bytes parameter must be > 0");
        }
        cfg.upload_budget_bytes = static_cast<size_t>(raw_upload_budget);
        cfg.initial_policy_json = declare_parameter<std::string>("policy_json", "");

        upload_budget_bytes_ = cfg.upload_budget_bytes;
        require_upload_ack_ = declare_parameter<bool>("require_upload_ack", true);
        const int64_t upload_period_ms = declare_parameter<int64_t>("upload_period_ms", 1000);
        const int64_t wal_flush_period_ms = declare_parameter<int64_t>("wal_flush_period_ms", 500);

        auto core_res = TrajectDbRecorderCore::create(cfg);
        if (!core_res) {
            throw std::runtime_error("TrajectDbRecorderCore init failed: " + core_res.error().message);
        }
        core_ = std::move(core_res.value());
        auto encrypted = core_->is_encrypted();
        if (!encrypted) throw std::runtime_error(encrypted.error().message);
        if (encrypted.value()) {
            RCLCPP_INFO(get_logger(), "Recorder encryption enabled");
        } else if (allow_plaintext_) {
            RCLCPP_WARN(get_logger(), "Recorder operating in plaintext mode");
        } else {
            throw std::runtime_error("Recorder encryption is required");
        }

        const auto imu_topic = declare_parameter<std::string>("imu_topic", "/imu/data");
        const auto odom_topic = declare_parameter<std::string>("odom_topic", "/odom");
        const auto cam_topic = declare_parameter<std::string>("camera_topic", "/camera/front/image_raw");
        const auto lidar_topic = declare_parameter<std::string>("lidar_topic", "/lidar/points");
        const auto disengage_topic = declare_parameter<std::string>("disengagement_topic", "/safety/disengagement");
        const auto policy_topic = declare_parameter<std::string>("ota_policy_topic", "/fleet/ota_trigger_policy");
        const auto clip_topic = declare_parameter<std::string>("upload_clip_topic", "/trajectdb/tdfr_clips");
        const auto clip_ack_topic =
            declare_parameter<std::string>("upload_ack_topic", "/trajectdb/tdfr_clips/ack");
        const auto clip_nack_topic =
            declare_parameter<std::string>("upload_nack_topic", "/trajectdb/tdfr_clips/nack");

        clip_pub_ = create_publisher<std_msgs::msg::UInt8MultiArray>(clip_topic, 10);

        clip_ack_sub_ = create_subscription<std_msgs::msg::String>(
            clip_ack_topic, 10,
            [this](const std_msgs::msg::String::SharedPtr msg) {
                auto r = core_->ack_clip(msg->data);
                if (!r) {
                    RCLCPP_WARN(get_logger(), "Clip ACK error: %s", r.error().message.c_str());
                }
            });

        clip_nack_sub_ = create_subscription<std_msgs::msg::String>(
            clip_nack_topic, 10,
            [this](const std_msgs::msg::String::SharedPtr msg) {
                auto r = core_->nack_clip(msg->data);
                if (!r) {
                    RCLCPP_WARN(get_logger(), "Clip NACK error: %s", r.error().message.c_str());
                } else if (!r.value()) {
                    RCLCPP_WARN(
                        get_logger(),
                        "Clip NACK did not requeue '%s' (already acknowledged, unknown, or evicted by a higher-priority clip)",
                        msg->data.c_str()
                    );
                }
            });

        imu_sub_ = create_subscription<sensor_msgs::msg::Imu>(
            imu_topic, rclcpp::SensorDataQoS(),
            [this](const sensor_msgs::msg::Imu::SharedPtr msg) {
                ImuSample s{
                    msg->linear_acceleration.x,
                    msg->linear_acceleration.y,
                    msg->linear_acceleration.z,
                    msg->angular_velocity.x,
                    msg->angular_velocity.y,
                    msg->angular_velocity.z,
                };
                auto r = core_->on_imu(stamp_to_ms(msg->header.stamp), s);
                if (!r) RCLCPP_WARN(get_logger(), "IMU ingest error: %s", r.error().message.c_str());
            });

        odom_sub_ = create_subscription<nav_msgs::msg::Odometry>(
            odom_topic, rclcpp::SensorDataQoS(),
            [this](const nav_msgs::msg::Odometry::SharedPtr msg) {
                OdometrySample o{
                    msg->pose.pose.position.x,
                    msg->pose.pose.position.y,
                    msg->pose.pose.position.z,
                    msg->twist.twist.linear.x,
                    msg->twist.twist.linear.y,
                    msg->twist.twist.angular.z,
                };
                auto r = core_->on_odometry(stamp_to_ms(msg->header.stamp), o);
                if (!r) RCLCPP_WARN(get_logger(), "Odometry ingest error: %s", r.error().message.c_str());
            });

        cam_sub_ = create_subscription<sensor_msgs::msg::Image>(
            cam_topic, rclcpp::SensorDataQoS(),
            [this](const sensor_msgs::msg::Image::SharedPtr msg) {
                std::span<const std::byte> bytes(
                    reinterpret_cast<const std::byte*>(msg->data.data()), msg->data.size()
                );
                auto r = core_->on_camera_frame(
                    stamp_to_ms(msg->header.stamp), 0, msg->width, msg->height, bytes, msg->encoding
                );
                if (!r) RCLCPP_WARN(get_logger(), "Camera ingest error: %s", r.error().message.c_str());
            });

        lidar_sub_ = create_subscription<sensor_msgs::msg::PointCloud2>(
            lidar_topic, rclcpp::SensorDataQoS(),
            [this](const sensor_msgs::msg::PointCloud2::SharedPtr msg) {
                std::span<const std::byte> bytes(
                    reinterpret_cast<const std::byte*>(msg->data.data()), msg->data.size()
                );
                auto r = core_->on_lidar_scan(stamp_to_ms(msg->header.stamp), bytes, 10.0, 5.0);
                if (!r) RCLCPP_WARN(get_logger(), "LiDAR ingest error: %s", r.error().message.c_str());
            });

        disengage_sub_ = create_subscription<std_msgs::msg::String>(
            disengage_topic, 10,
            [this](const std_msgs::msg::String::SharedPtr msg) {
                const int64_t now_ms = now().nanoseconds() / 1'000'000;
                auto r = core_->on_disengagement(now_ms, 8.0, 4.5, msg->data);
                if (!r) RCLCPP_ERROR(get_logger(), "Disengagement ingest error: %s", r.error().message.c_str());
            });

        policy_sub_ = create_subscription<std_msgs::msg::String>(
            policy_topic, 10,
            [this](const std_msgs::msg::String::SharedPtr msg) {
                auto r = core_->install_ota_policy(msg->data);
                if (!r) {
                    RCLCPP_WARN(get_logger(), "Rejected OTA trigger policy: %s", r.error().message.c_str());
                } else {
                    RCLCPP_INFO(get_logger(), "Installed OTA fleet trigger policy");
                }
            });

        upload_timer_ = create_wall_timer(
            std::chrono::milliseconds(std::max<int64_t>(50, upload_period_ms)),
            [this]() { drain_and_publish_clips(); }
        );

        wal_timer_ = create_wall_timer(
            std::chrono::milliseconds(std::max<int64_t>(50, wal_flush_period_ms)),
            [this]() {
                auto r = core_->periodic_flush(now().nanoseconds() / 1'000'000);
                if (!r) RCLCPP_WARN(get_logger(), "WAL flush error: %s", r.error().message.c_str());
            }
        );

        RCLCPP_INFO(get_logger(), "TrajectDbRecorderNode v1.10.0 initialized (engine=%s)",
                    std::string(EdgeDb::version()).c_str());
    }

    void finish_recording() {
        auto r = core_->flush_clips_and_wal();
        if (!r) RCLCPP_ERROR(get_logger(), "Shutdown flush error: %s", r.error().message.c_str());
    }

private:
    int64_t stamp_to_ms(const builtin_interfaces::msg::Time& stamp) {
        const auto supplied = static_cast<int64_t>(stamp.sec) * 1000LL +
                              static_cast<int64_t>(stamp.nanosec) / 1'000'000LL;
        const auto timestamp = detail_ros2::sensor_time_ms(supplied, now().nanoseconds() / 1'000'000);
        if (timestamp != supplied) {
            RCLCPP_WARN_THROTTLE(get_logger(), *get_clock(), 5000,
                                 "Using receipt time for a sensor stamp outside the node clock range");
        }
        return timestamp;
    }

    void drain_and_publish_clips() {
        auto expired = core_->requeue_expired(TrajectDbRecorderCore::Clock::now());
        if (!expired) {
            RCLCPP_WARN(get_logger(), "Clip retry error: %s", expired.error().message.c_str());
        } else if (expired.value()) {
            RCLCPP_WARN(get_logger(), "Requeued %zu clips awaiting confirmation", expired.value());
        }
        auto stats = core_->flight_stats();
        if (stats) {
            const auto dropped = detail::extract_json_i64(stats.value(), "clips_dropped_low_priority").value_or(0);
            if (dropped > last_dropped_) {
                RCLCPP_WARN(get_logger(), "Recorder dropped %lld clips since the previous check",
                            static_cast<long long>(dropped - last_dropped_));
            }
            last_dropped_ = dropped;
        }
        // Never drain or acknowledge clips when zero upload subscribers are connected!
        if (!clip_pub_ || clip_pub_->get_subscription_count() == 0) {
            return;
        }
        auto clips_res = core_->drain_encrypted_clips(upload_budget_bytes_);
        if (!clips_res) {
            RCLCPP_WARN(get_logger(), "Clip drain error: %s", clips_res.error().message.c_str());
            return;
        }
        for (const auto& clip : clips_res.value()) {
            if (!clip.encrypted && !allow_plaintext_) {
                RCLCPP_ERROR(get_logger(), "Refusing plaintext clip in encrypted mode");
                (void)core_->nack_clip(clip.clip_id);
                continue;
            }
            if (clip.tdfr_bytes.size() > upload_budget_bytes_) {
                RCLCPP_WARN(get_logger(), "Publishing a single %zu-byte clip over the %zu-byte budget",
                            clip.tdfr_bytes.size(), upload_budget_bytes_);
            }
            std_msgs::msg::UInt8MultiArray msg;
            msg.data.resize(clip.tdfr_bytes.size());
            for (size_t i = 0; i < clip.tdfr_bytes.size(); ++i) {
                msg.data[i] = std::to_integer<uint8_t>(clip.tdfr_bytes[i]);
            }
            try {
                clip_pub_->publish(msg);
            } catch (const std::exception& ex) {
                RCLCPP_WARN(get_logger(), "Clip publish failed (%s); re-enqueuing clip", ex.what());
                (void)core_->nack_clip(clip.clip_id);
                continue;
            }
            // By default (`require_upload_ack_ == true`), ACK is gated on explicit confirmation
            // arriving on `upload_ack_topic` before removing a clip from durable storage.
            if (!require_upload_ack_) {
                auto ack = core_->ack_clip(clip.clip_id);
                if (!ack) {
                    RCLCPP_WARN(get_logger(), "Clip ACK error: %s", ack.error().message.c_str());
                }
            }
        }
    }

    std::unique_ptr<TrajectDbRecorderCore> core_;
    size_t upload_budget_bytes_ = 2 * 1024 * 1024;
    bool require_upload_ack_ = true;
    bool allow_plaintext_ = false;
    int64_t last_dropped_ = 0;
    rclcpp::Publisher<std_msgs::msg::UInt8MultiArray>::SharedPtr clip_pub_;
    rclcpp::Subscription<std_msgs::msg::String>::SharedPtr clip_ack_sub_;
    rclcpp::Subscription<std_msgs::msg::String>::SharedPtr clip_nack_sub_;
    rclcpp::Subscription<sensor_msgs::msg::Imu>::SharedPtr imu_sub_;
    rclcpp::Subscription<nav_msgs::msg::Odometry>::SharedPtr odom_sub_;
    rclcpp::Subscription<sensor_msgs::msg::Image>::SharedPtr cam_sub_;
    rclcpp::Subscription<sensor_msgs::msg::PointCloud2>::SharedPtr lidar_sub_;
    rclcpp::Subscription<std_msgs::msg::String>::SharedPtr disengage_sub_;
    rclcpp::Subscription<std_msgs::msg::String>::SharedPtr policy_sub_;
    rclcpp::TimerBase::SharedPtr upload_timer_;
    rclcpp::TimerBase::SharedPtr wal_timer_;
};

#endif  // TRAJECTDB_HAS_RCLCPP

}  // namespace trajectdb::ros2

#ifdef TRAJECTDB_HAS_RCLCPP
int main(int argc, char** argv) {
    rclcpp::init(argc, argv);
    auto node = std::make_shared<trajectdb::ros2::TrajectDbRecorderNode>();
    rclcpp::spin(node);
    node->finish_recording();
    rclcpp::shutdown();
    return 0;
}
#elif defined(TRAJECTDB_ROS2_STANDALONE_TEST)
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace {

void require(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "[ROS2-FAIL] " << msg << "\n";
        std::exit(1);
    }
}

bool bytes_contain(std::span<const std::byte> data, std::string_view needle) {
    std::string_view view(reinterpret_cast<const char*>(data.data()), data.size());
    return view.find(needle) != std::string_view::npos;
}

std::vector<std::byte> read_file(const std::filesystem::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    require(ifs.good(), "failed to read file");
    std::vector<char> raw((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    std::vector<std::byte> out(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        out[i] = static_cast<std::byte>(static_cast<unsigned char>(raw[i]));
    }
    return out;
}

// Creates a directory no other run owns. Several test binaries compile and run this node at the
// same time, so the name carries the process id, and create_directory refuses an existing name
// instead of sharing (and later deleting) another run's files.
std::filesystem::path create_run_dir() {
#ifdef _WIN32
    const auto pid = static_cast<unsigned long long>(GetCurrentProcessId());
#else
    const auto pid = static_cast<unsigned long long>(getpid());
#endif
    const auto base = std::filesystem::temp_directory_path();
    constexpr unsigned attempts = 16;
    for (unsigned attempt = 0; attempt < attempts; ++attempt) {
        const auto tick = static_cast<unsigned long long>(
            std::chrono::steady_clock::now().time_since_epoch().count());
        auto dir = base / ("trajectdb_ros2_recorder_e2e_" + std::to_string(pid) + "_" +
                           std::to_string(tick) + "_" + std::to_string(attempt));
        std::error_code ec;
        if (std::filesystem::create_directory(dir, ec)) {
            return dir;
        }
        if (ec) {
            std::cerr << "[ROS2-FAIL] cannot create " << dir.string() << ": " << ec.message()
                      << "\n";
            std::exit(1);
        }
    }
    require(false, "every candidate temp directory name already existed");
    return {};
}

}  // namespace

int main() {
    using namespace trajectdb;
    using namespace trajectdb::ros2;

    // A per-run directory: a shared path made one concurrent run fail with "already open".
    const auto tmp_dir = create_run_dir();

    const std::string key_hex =
        "00112233445566778899aabbccddeeff0123456789abcdef0123456789abcdef";

    const std::string policy_v1 =
        R"({"policy_id":"ros2-autonomy-fleet","version":1,"fleet_id":"fleet-ros2","vehicle_or_node_id":"robot-humble-01",)"
        R"("max_ring_bytes":524288,"max_ring_duration_ms":20000,"rules":[)"
        R"({"rule_id":"p0_disengage","priority":0,"pre_trigger_ms":3000,"post_trigger_ms":1000,)"
        R"("cooldown_ms":200,"max_clips_per_hour":60,)"
        R"("condition":{"type":"human_steering_override","min_torque_nm":4.5}},)"
        R"({"rule_id":"p2_shadow_div","priority":2,"pre_trigger_ms":3000,"post_trigger_ms":1000,)"
        R"("cooldown_ms":200,"max_clips_per_hour":60,)"
        R"("condition":{"type":"shadow_policy_divergence","min_l2":0.8,"consecutive_frames":2}}]})";

    RecorderConfig cfg;
    cfg.db_path = (tmp_dir / "ros2_robot.tedge").string();
    cfg.encryption_key_hex = key_hex;
    cfg.episode_id = "ros2_ep_42";
    cfg.max_ring_bytes = 512 * 1024;
    cfg.max_ring_duration_ms = 20'000;
    cfg.initial_policy_json = policy_v1;

    {
        RecorderConfig missing;
        missing.encryption_key_env.clear();
        missing.db_path = (tmp_dir / "without_key.tedge").string();
        require(!TrajectDbRecorderCore::create(missing), "require a key by default");
        require(!std::filesystem::exists(missing.db_path), "validate before opening the recorder");
        missing.allow_plaintext = true;
        auto plain = TrajectDbRecorderCore::create(missing).value();
        require(!plain->is_encrypted().value(), "explicit plaintext mode");
        require(detail_ros2::reason_text("a\xC2\xB0\xF0\x9F\x8C\x8D") == "a\xC2\xB0\xF0\x9F\x8C\x8D",
                "preserve valid multibyte text");
        require(detail_ros2::reason_text("x\xB0") == "x\xEF\xBF\xBD", "replace incomplete text");
        require(detail_ros2::sensor_time_ms(2'147'483'647'000, 11'000) == 11'000, "future sensor time");
        require(detail_ros2::sensor_time_ms(10'500, 11'000) == 10'500, "nearby sensor time");
        require(detail_ros2::sensor_time_ms(100, 11'000) == 11'000, "stale sensor time");
    }

    {
        RecorderConfig separate = cfg;
        separate.db_path = (tmp_dir / "events.tedge").string();
        separate.initial_policy_json.replace(separate.initial_policy_json.find("524288"), 6,
                                             "8388608,\"compress_clips\":false");
        auto core = TrajectDbRecorderCore::create(separate).value();
        std::vector<std::byte> scan(3 * 1024 * 1024, std::byte{0x4a});
        require(core->on_lidar_scan(13'000, scan, 12., 3.).has_value(), "capture large scan");
        const auto adjusted = detail_ros2::sensor_time_ms(2'147'483'647'000, 14'000);
        require(core->on_imu(adjusted, ImuSample{}).has_value(), "accept corrected sensor time");
        auto result = core->on_disengagement(15'000, 7.8, 5.2, "brake temp 90\xB0" "C");
        require(result && result.value().find("\"triggered\":true") != std::string::npos,
                "record a disengagement with a malformed reason");
        require(core->periodic_flush(16'000).has_value(), "finish incident");
        auto spans = core->query_sql("SELECT COUNT(*) FROM spans WHERE status = 'error'").value();
        require(spans.find("[1]") != std::string::npos, "record error span");
        auto clips = core->drain_encrypted_clips(separate.upload_budget_bytes).value();
        require(clips.size() == 1 && clips[0].priority == 0 && clips[0].encrypted &&
                    clips[0].frame_count == 3 && clips[0].tdfr_bytes.size() > separate.upload_budget_bytes,
                "deliver one incident even when larger than the upload budget");
        const auto now = TrajectDbRecorderCore::Clock::now();
        require(core->requeue_expired(now).value() == 0, "fresh delivery remains in flight");
        require(core->drain_encrypted_clips(1024 * 1024).value().empty(), "no immediate repeat");
        require(core->requeue_expired(now + separate.upload_ack_timeout).value() == 1, "retry missing ACK");
        auto again = core->drain_encrypted_clips(separate.upload_budget_bytes).value();
        require(again.size() == 1 && again[0].clip_id == clips[0].clip_id, "retry same clip");
        require(core->ack_clip(again[0].clip_id).value(), "confirm retry");
        require(core->requeue_expired(now + separate.upload_ack_timeout * 2).value() == 0,
                "confirmed delivery stays complete");
    }

    {
        auto core = TrajectDbRecorderCore::create(cfg).value();

        // Anti-rollback check: re-installing policy v1 must fail closed!
        require(!core->install_ota_policy(policy_v1).has_value(),
                "OTA policy anti-rollback must reject duplicate v1");

        // Stream IMU, Odometry, Camera, and LiDAR frames
        const auto before_bad_imu = core->flight_stats().value();
        auto bad_imu = core->on_imu(9'999, ImuSample{std::numeric_limits<double>::quiet_NaN(), 0., 0., 0., 0., 0.});
        require(!bad_imu && bad_imu.error().code == ErrorCode::InvalidArgument, "reject non-finite IMU");
        require(core->flight_stats().value() == before_bad_imu, "invalid IMU must not reach recorder");
        require(core->on_imu(10'000, ImuSample{0.2, -0.1, 9.81, 0.0, 0.0, 0.05}).has_value(), "IMU frame");
        require(core->on_odometry(10'100, OdometrySample{1.0, 2.0, 0.0, 12.5, 0.0, 0.02}).has_value(), "Odom frame");

        std::string cam_canary = "ROS2_CAMERA_CANARY_SECRET_8899";
        std::vector<std::byte> cam_buf(64 * 4, std::byte{0x22});
        std::memcpy(cam_buf.data(), cam_canary.data(), cam_canary.size());
        require(core->on_camera_frame(10'200, 0, 8, 8, cam_buf).has_value(), "Camera frame");

        std::vector<std::byte> lidar_buf(128, std::byte{0x77});
        require(core->on_lidar_scan(10'300, lidar_buf, 14.2, 4.1).has_value(), "LiDAR frame");

        // Trigger P2 shadow-policy divergence FIRST (2 consecutive frames)
        require(core->on_shadow_policy_output(11'000, 0.92, "shadow_step_1").has_value(), "shadow 1");
        auto p2 = core->on_shadow_policy_output(11'100, 0.96, "shadow_step_2").value();
        require(p2.find("\"triggered\":true") != std::string::npos, "P2 shadow divergence must trigger");
        require(core->on_imu(14'000, ImuSample{0.0, 0.0, 9.81, 0.0, 0.0, 0.0}).has_value(), "close P2 window");

        // Trigger P0 human disengagement LATER -> MUST preempt P2 in upload queue!
        auto p0 = core->on_disengagement(15'000, 7.8, 5.2, "ROS2_DISENGAGE_CANARY_5511").value();
        require(p0.find("\"triggered\":true") != std::string::npos, "P0 disengagement must trigger");
        require(core->periodic_flush(15'100).has_value(), "timer must flush WAL");

        for (int64_t ts : {15'200, 15'500, 15'800, 16'000}) {
            require(core->on_imu(ts, ImuSample{}).has_value(), "post-trigger IMU");
        }

        // Verify encrypted WAL on disk leaks ZERO plaintext canaries!
        auto wal_disk = read_file(cfg.db_path + ".wal");
        require(wal_disk.size() > 16, "encrypted .tedge.wal must be non-empty");
        require(!bytes_contain(wal_disk, "ROS2_DISENGAGE_CANARY_5511"),
                "encrypted ROS2 WAL must leak 0 disengagement canaries");
        require(!bytes_contain(wal_disk, "ROS2_CAMERA_CANARY_SECRET_8899"),
                "encrypted ROS2 WAL must leak 0 camera canaries");

        // Drain encrypted TDFR v1 clips -> verify P0 preempts P2 & zero plaintext canary leaks!
        auto clips = core->drain_encrypted_clips(1024 * 1024).value();
        require(clips.size() == 2, "must drain both P0 and P2 encrypted TDFR clips");
        require(clips[0].priority == 0 && clips[0].primary_rule_id == "p0_disengage",
                "P0 disengagement clip must preempt P2 shadow clip");
        require(clips[0].frame_count == 6, "WAL timer must preserve all 4 post-trigger frames");
        require(clips[0].window_end_ms == 16'000, "P0 clip window_end_ms must cover full post-trigger window");
        require(clips[1].priority == 2 && clips[1].primary_rule_id == "p2_shadow_div",
                "second clip must be P2 shadow divergence");

        for (const auto& c : clips) {
            require(c.encrypted, "every ROS2 TDFR clip must be encrypted");
            require(c.tdfr_bytes.size() > 80 &&
                        std::to_integer<char>(c.tdfr_bytes[0]) == 'T' &&
                        std::to_integer<char>(c.tdfr_bytes[1]) == 'D' &&
                        std::to_integer<char>(c.tdfr_bytes[2]) == 'F' &&
                        std::to_integer<char>(c.tdfr_bytes[3]) == 'R',
                    "clip container magic must be TDFR");
            require(!bytes_contain(c.tdfr_bytes, "ROS2_CAMERA_CANARY_SECRET_8899"),
                    "TDFR clip must leak 0 camera canaries");
            require(!bytes_contain(c.tdfr_bytes, "ROS2_DISENGAGE_CANARY_5511"),
                    "TDFR clip must leak 0 disengagement canaries");
            require(core->ack_clip(c.clip_id).value(), "first clip ACK must return true");
            require(!core->ack_clip(c.clip_id).value(), "second clip ACK must be idempotent");
        }
        std::string policy_v2 = policy_v1;
        policy_v2.replace(policy_v2.find("\"version\":1"), 11, "\"version\":2");
        require(core->install_ota_policy(policy_v2).has_value(), "install newer OTA policy");
    }

    // Reopen persistent encrypted DB -> verify disengagement span & IMU frames survived!
    {
        auto defaults = cfg;
        defaults.max_ring_duration_ms = 30'000;
        auto reopened = TrajectDbRecorderCore::create(defaults).value();
        auto state = reopened->flight_stats().value();
        require(detail::extract_json_i64(state, "max_ring_duration_ms") == 20'000,
                "a deployed policy retains its ring duration");
        require(detail::extract_json_i64(state, "active_policy_version") == 2,
                "startup v1 must preserve stored OTA v2");
        require(reopened->drain_encrypted_clips(1024 * 1024).value().empty(),
                "ACKed P0 and P2 must stay out of the upload queue");
        auto sql = reopened->query_sql("SELECT COUNT(*) FROM spans WHERE status = 'error'").value();
        require(sql.find("[1]") != std::string::npos, "disengagement span must survive encrypted WAL reopen");
        require(reopened->checkpoint().has_value(), "post-reopen checkpoint must succeed");

        const double nan = std::numeric_limits<double>::quiet_NaN();
        const double inf = std::numeric_limits<double>::infinity();
        auto bad_imu = reopened->on_imu(20'000, ImuSample{nan, 0.0, 9.81, 0.0, 0.0, 0.0});
        require(!bad_imu && bad_imu.error().code == ErrorCode::InvalidArgument,
                "ROS 2 on_imu must reject NaN");
        auto bad_odom = reopened->on_odometry(20'100, OdometrySample{inf, 0.0, 0.0, 1.0, 0.0, 0.0});
        require(!bad_odom && bad_odom.error().code == ErrorCode::InvalidArgument,
                "ROS 2 on_odometry must reject Infinity");
        auto bad_lidar = reopened->on_lidar_scan(20'200, {}, 10.0, inf);
        require(!bad_lidar && bad_lidar.error().code == ErrorCode::InvalidArgument,
                "ROS 2 on_lidar_scan must reject infinite TTC");
        auto bad_disengage = reopened->on_disengagement(20'300, nan, 0.0, "sensor_fault");
        require(!bad_disengage && bad_disengage.error().code == ErrorCode::InvalidArgument,
                "ROS 2 on_disengagement must reject NaN");
        auto sql_after = reopened->query_sql("SELECT COUNT(*) FROM spans WHERE status = 'error'").value();
        require(sql_after.find("[1]") != std::string::npos,
                "rejected disengagement must not record an error span");
    }

    // A small telemetry budget makes the storage-full path reproducible in CI.
    {
        cfg.db_path = (tmp_dir / "limited.tedge").string();
        cfg.max_store_bytes = 1024;
        auto core = TrajectDbRecorderCore::create(cfg).value();
        std::vector<std::byte> camera(4096, std::byte{0x3e});
        auto image = core->on_camera_frame(14'000, 0, 32, 32, camera);
        require(!image && image.error().message.find("store full") != std::string::npos,
                "report camera refusal");
        auto disengaged = core->on_disengagement(15'000, 8.0, 4.5, "override");
        require(!disengaged && disengaged.error().message.find("store full") != std::string::npos,
                "report span refusal");
        require(core->periodic_flush(16'000).has_value(), "close full window");
        auto clips = core->drain_encrypted_clips(1024 * 1024).value();
        require(clips.size() == 1 && clips[0].primary_rule_id == "p0_disengage"
                && clips[0].priority == 0 && clips[0].frame_count == 2,
                "recorder must retain refused camera and disengagement frames");
    }

    std::filesystem::remove_all(tmp_dir);
    std::cout << "ALL_ROS2_RECORDER_E2E_PASSED\n";
    return 0;
}
#endif
