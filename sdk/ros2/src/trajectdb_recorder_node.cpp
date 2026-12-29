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
#include <utility>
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
    /// When true, apply `max_ring_bytes` and `max_ring_duration_ms` even when a stored or initial
    /// OTA policy is active; when false (default), an active policy retains its own ring limits.
    bool apply_ring_limits = false;
    /// Maximum allowed past sensor timestamp lag (ms); 0 defaults to 2 seconds.
    int64_t max_sensor_past_skew_ms = 2'000;
    /// Maximum allowed future sensor timestamp lead (ms) before replacing with receipt time.
    int64_t max_sensor_future_skew_ms = 1'000;
    bool wal_sync = false;
    size_t wal_checkpoint_threshold_bytes = 0;
    size_t max_store_bytes = 256 * 1024 * 1024;
    size_t upload_budget_bytes = 2 * 1024 * 1024;
    /// Memory limit for copies of drained clips, kept until each is ACKed or back in the queue so
    /// that a clip the engine evicts meanwhile is not lost. The least urgent, oldest go first.
    size_t max_held_bytes = 128 * 1024 * 1024;
    std::string initial_policy_json;
    bool allow_plaintext = false;
    std::chrono::milliseconds upload_ack_timeout{30'000};
};

namespace detail_ros2 {

struct NormalizedSensorTime {
    int64_t timestamp_ms = 0;
    bool replaced = false;
    int64_t original_stamp_ms = 0;
};

// Normalize sensor timestamps against configurable past/future skew bounds so delayed in-ring
// sensor pipelines (e.g. camera/LiDAR) preserve accurate event timing while gross device clock
// jumps fall back to the node receipt clock and record `original_stamp_ms`.
inline NormalizedSensorTime normalize_sensor_time_ms(
    int64_t stamp,
    int64_t now,
    int64_t max_past_skew_ms,
    int64_t max_future_skew_ms
) {
    const int64_t past = std::max<int64_t>(0, max_past_skew_ms);
    const int64_t future = std::max<int64_t>(0, max_future_skew_ms);
    const int64_t min_ok =
        now > std::numeric_limits<int64_t>::min() + past ? now - past : std::numeric_limits<int64_t>::min();
    const int64_t max_ok =
        now < std::numeric_limits<int64_t>::max() - future ? now + future : std::numeric_limits<int64_t>::max();
    if (stamp > 0 && stamp >= min_ok && stamp <= max_ok) {
        return NormalizedSensorTime{stamp, false, stamp};
    }
    return NormalizedSensorTime{now, true, stamp};
}

// Convenience overload preserving symmetric tolerance behavior for direct callers.
inline int64_t sensor_time_ms(
    int64_t stamp,
    int64_t now,
    int64_t max_past_skew_ms = 1'000,
    int64_t max_future_skew_ms = 1'000
) {
    return normalize_sensor_time_ms(stamp, now, max_past_skew_ms, max_future_skew_ms).timestamp_ms;
}

inline std::string normalize_clip_id(std::string_view raw) {
    size_t start = 0;
    while (start < raw.size() &&
           (raw[start] == ' ' || raw[start] == '\t' || raw[start] == '\n' || raw[start] == '\r')) {
        ++start;
    }
    size_t end = raw.size();
    while (end > start &&
           (raw[end - 1] == ' ' || raw[end - 1] == '\t' || raw[end - 1] == '\n' || raw[end - 1] == '\r')) {
        --end;
    }
    std::string out;
    out.reserve(end - start);
    for (size_t i = start; i < end; ++i) {
        const unsigned char c = static_cast<unsigned char>(raw[i]);
        if (c >= 'A' && c <= 'Z') {
            out.push_back(static_cast<char>(c - 'A' + 'a'));
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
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

        if (cfg.max_sensor_past_skew_ms < 0 || cfg.max_sensor_future_skew_ms < 0) {
            return EdgeError{ErrorCode::InvalidArgument, "sensor skew bounds must be >= 0"};
        }
        constexpr auto kMaxAckTimeout = std::chrono::hours(24);
        if (cfg.upload_ack_timeout.count() <= 0 || cfg.upload_ack_timeout > kMaxAckTimeout) {
            return EdgeError{
                ErrorCode::InvalidArgument,
                "upload_ack_timeout_ms must be between 1 ms and 86400000 ms (24 hours)"
            };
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
        const bool had_active_policy =
            detail::extract_json_i64(stored.value(), "active_policy_version").has_value();
        if (!had_active_policy) {
            auto fc = db.flight_configure(cfg.max_ring_bytes, cfg.max_ring_duration_ms);
            if (!fc) return fc.error();
        }

        std::string startup_policy_notice;
        if (!cfg.initial_policy_json.empty()) {
            auto pol = db.flight_deploy_policy_json(cfg.initial_policy_json);
            if (!pol) {
                // A persistent recorder may have a newer OTA policy than the startup parameter.
                if (pol.error().message.find("anti-rollback") == std::string::npos) return pol.error();
                auto state = db.flight_stats();
                const auto active_ver =
                    state ? detail::extract_json_i64(state.value(), "active_policy_version") : std::nullopt;
                if (!active_ver.has_value()) {
                    return pol.error();
                }
                startup_policy_notice =
                    "retained stored OTA policy version " + std::to_string(*active_ver) +
                    "; skipped startup initial_policy_json (" + pol.error().message + ")";
            }
        }

        if (cfg.apply_ring_limits) {
            auto fc = db.flight_configure(cfg.max_ring_bytes, cfg.max_ring_duration_ms);
            if (!fc) return fc.error();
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

        std::unique_ptr<TrajectDbRecorderCore> core(
            new TrajectDbRecorderCore(std::move(sanitized_cfg), std::move(db), std::move(startup_policy_notice))
        );
        core->look_through_restored_queue();
        return core;
    }

    [[nodiscard]] Result<void> install_ota_policy(std::string_view policy_json) {
        std::lock_guard<std::mutex> lk(mu_);
        return db_.flight_deploy_policy_json(policy_json);
    }

    [[nodiscard]] detail_ros2::NormalizedSensorTime normalize_sensor_timestamp(
        int64_t sensor_stamp_ms,
        int64_t node_now_ms
    ) const noexcept {
        const int64_t past_skew =
            cfg_.max_sensor_past_skew_ms > 0 ? cfg_.max_sensor_past_skew_ms : 2'000;
        return detail_ros2::normalize_sensor_time_ms(
            sensor_stamp_ms,
            node_now_ms,
            past_skew,
            cfg_.max_sensor_future_skew_ms
        );
    }

    [[nodiscard]] Result<std::string> on_imu(int64_t timestamp_ms, const ImuSample& sample) {
        return on_imu_impl(timestamp_ms, std::nullopt, std::nullopt, sample);
    }

    [[nodiscard]] Result<std::string> on_imu_at(
        int64_t sensor_stamp_ms,
        int64_t node_now_ms,
        const ImuSample& sample,
        bool* timestamp_replaced = nullptr
    ) {
        const auto norm = normalize_sensor_timestamp(sensor_stamp_ms, node_now_ms);
        if (timestamp_replaced != nullptr) *timestamp_replaced = norm.replaced;
        const int64_t accepted_lag =
            norm.replaced || node_now_ms <= sensor_stamp_ms ? 0 : node_now_ms - sensor_stamp_ms;
        return on_imu_impl(
            norm.timestamp_ms,
            norm.replaced ? std::optional<int64_t>(norm.original_stamp_ms) : std::nullopt,
            accepted_lag,
            sample
        );
    }

    [[nodiscard]] Result<std::string> on_odometry(
        int64_t timestamp_ms,
        const OdometrySample& odom
    ) {
        return on_odometry_impl(timestamp_ms, std::nullopt, std::nullopt, odom);
    }

    [[nodiscard]] Result<std::string> on_odometry_at(
        int64_t sensor_stamp_ms,
        int64_t node_now_ms,
        const OdometrySample& odom,
        bool* timestamp_replaced = nullptr
    ) {
        const auto norm = normalize_sensor_timestamp(sensor_stamp_ms, node_now_ms);
        if (timestamp_replaced != nullptr) *timestamp_replaced = norm.replaced;
        const int64_t accepted_lag =
            norm.replaced || node_now_ms <= sensor_stamp_ms ? 0 : node_now_ms - sensor_stamp_ms;
        return on_odometry_impl(
            norm.timestamp_ms,
            norm.replaced ? std::optional<int64_t>(norm.original_stamp_ms) : std::nullopt,
            accepted_lag,
            odom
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
        return on_camera_frame_impl(timestamp_ms, std::nullopt, std::nullopt, camera_id, width, height, image_bytes, format);
    }

    [[nodiscard]] Result<std::string> on_camera_frame_at(
        int64_t sensor_stamp_ms,
        int64_t node_now_ms,
        uint8_t camera_id,
        uint32_t width,
        uint32_t height,
        std::span<const std::byte> image_bytes,
        std::string_view format = "rgba8",
        bool* timestamp_replaced = nullptr
    ) {
        const auto norm = normalize_sensor_timestamp(sensor_stamp_ms, node_now_ms);
        if (timestamp_replaced != nullptr) *timestamp_replaced = norm.replaced;
        const int64_t accepted_lag =
            norm.replaced || node_now_ms <= sensor_stamp_ms ? 0 : node_now_ms - sensor_stamp_ms;
        return on_camera_frame_impl(
            norm.timestamp_ms,
            norm.replaced ? std::optional<int64_t>(norm.original_stamp_ms) : std::nullopt,
            accepted_lag,
            camera_id,
            width,
            height,
            image_bytes,
            format
        );
    }

    [[nodiscard]] Result<std::string> on_lidar_scan(
        int64_t timestamp_ms,
        std::span<const std::byte> pointcloud_bytes,
        double min_obstacle_dist_m,
        double ttc_s
    ) {
        return on_lidar_scan_impl(timestamp_ms, std::nullopt, std::nullopt, pointcloud_bytes, min_obstacle_dist_m, ttc_s);
    }

    [[nodiscard]] Result<std::string> on_lidar_scan_at(
        int64_t sensor_stamp_ms,
        int64_t node_now_ms,
        std::span<const std::byte> pointcloud_bytes,
        double min_obstacle_dist_m,
        double ttc_s,
        bool* timestamp_replaced = nullptr
    ) {
        const auto norm = normalize_sensor_timestamp(sensor_stamp_ms, node_now_ms);
        if (timestamp_replaced != nullptr) *timestamp_replaced = norm.replaced;
        const int64_t accepted_lag =
            norm.replaced || node_now_ms <= sensor_stamp_ms ? 0 : node_now_ms - sensor_stamp_ms;
        return on_lidar_scan_impl(
            norm.timestamp_ms,
            norm.replaced ? std::optional<int64_t>(norm.original_stamp_ms) : std::nullopt,
            accepted_lag,
            pointcloud_bytes,
            min_obstacle_dist_m,
            ttc_s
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
        int64_t largest_accepted_lag_ms = 0;
        for (const auto& [source, lag_ms] : accepted_sensor_lags_ms_) {
            (void)source;
            largest_accepted_lag_ms = std::max(largest_accepted_lag_ms, lag_ms);
        }
        const int64_t close_now_ms = now_ms >= largest_accepted_lag_ms
            ? now_ms - largest_accepted_lag_ms
            : 0;
        auto elapsed = db_.flight_close_completed_clips(close_now_ms);
        auto flushed = db_.flush_wal();
        if (auto stats = db_.flight_stats()) note_sealed_clips_locked(stats.value());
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
        std::optional<EdgeError> first_error;
        for (auto it = in_flight_.begin(); it != in_flight_.end();) {
            if (now - it->second < cfg_.upload_ack_timeout) {
                ++it;
                continue;
            }
            auto returned = nack_or_keep_held_locked(it->first);
            if (!returned) {
                // Retried at the next check; the other clips do not have to wait for this one.
                if (!first_error) first_error = returned.error();
                ++it;
                continue;
            }
            if (returned.value()) ++count;
            it = in_flight_.erase(it);
        }
        if (first_error) return *first_error;
        return count;
    }

    struct QueueLossDelta {
        int64_t dropped = 0;
        int64_t evicted = 0;
    };

    [[nodiscard]] Result<QueueLossDelta> poll_queue_loss_deltas() {
        std::lock_guard<std::mutex> lk(mu_);
        auto stats = db_.flight_stats();
        if (!stats) return stats.error();
        const int64_t dropped =
            detail::extract_json_i64(stats.value(), "clips_dropped_low_priority").value_or(0);
        const int64_t evicted =
            detail::extract_json_i64(stats.value(), "clips_evicted_low_priority").value_or(0);
        QueueLossDelta delta{
            dropped > last_dropped_ ? dropped - last_dropped_ : 0,
            evicted > last_evicted_ ? evicted - last_evicted_ : 0,
        };
        last_dropped_ = dropped;
        last_evicted_ = evicted;
        return delta;
    }

    [[nodiscard]] const std::string& startup_policy_notice() const noexcept {
        return startup_policy_notice_;
    }

    [[nodiscard]] Result<std::vector<FlightClip>> drain_encrypted_clips(size_t max_bytes) {
        std::lock_guard<std::mutex> lk(mu_);
        requeue_held_clips_locked();
        auto clips = db_.flight_drain_clips(max_bytes);
        if (!clips || max_bytes == 0) return clips;
        probe_for_urgent_clips_locked(clips.value(), max_bytes);
        select_batch_locked(clips.value(), max_bytes);
        const auto now = Clock::now();
        for (const auto& clip : clips.value()) {
            const auto id = detail_ros2::normalize_clip_id(clip.clip_id);
            in_flight_[id] = now;
            if (!held_clips_.contains(id)) hold_locked(clip);
        }
        return clips;
    }

    [[nodiscard]] Result<bool> ack_clip(std::string_view clip_id) {
        std::lock_guard<std::mutex> lk(mu_);
        const std::string norm = detail_ros2::normalize_clip_id(clip_id);
        if (norm.empty()) return false;
        // Delegate directly to persistent engine state after ASCII-lowercase normalization so
        // uppercase ACKs, late ACKs after requeue timeout, and post-restart ACKs all succeed
        // while unknown or already-acknowledged IDs still return false.
        auto result = db_.flight_ack_clip(norm);
        if (!result) return result;
        in_flight_.erase(norm);
        seen_clips_.erase(norm);
        // The engine reports a clip it evicted as unknown; the ACK still confirms the held copy.
        const bool held = held_clips_.erase(norm) > 0;
        return result.value() || held;
    }

    [[nodiscard]] Result<bool> nack_clip(std::string_view clip_id) {
        std::lock_guard<std::mutex> lk(mu_);
        const std::string norm = detail_ros2::normalize_clip_id(clip_id);
        if (norm.empty()) return false;
        auto result = nack_or_keep_held_locked(norm);
        if (result) in_flight_.erase(norm);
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
    struct SeenClip {
        int priority;
        size_t bytes;
        bool queued;  // back in the queue, as opposed to drained
    };

    TrajectDbRecorderCore(RecorderConfig cfg, EdgeDb db, std::string startup_policy_notice)
        : cfg_(std::move(cfg)),
          db_(std::move(db)),
          startup_policy_notice_(std::move(startup_policy_notice)) {}

    /// Give a drained clip back to the engine, or keep it here if the engine does not take it.
    void requeue_or_hold_locked(FlightClip clip) {
        auto returned = db_.flight_nack_clip(clip.clip_id);
        if (returned && returned.value()) {
            note_requeued_locked(detail_ros2::normalize_clip_id(clip.clip_id));
        } else {
            hold_locked(std::move(clip));
        }
    }

    /// Keep a drained clip until it is ACKed or a NACK returns `1`. Until then these bytes may be
    /// the only copy: a NACK returns `0` once the engine has evicted the clip, and fails when it
    /// cannot be logged.
    void hold_locked(FlightClip clip) {
        auto new_id = detail_ros2::normalize_clip_id(clip.clip_id);
        held_clips_.insert_or_assign(std::move(new_id), std::move(clip));
        size_t total = 0;
        for (const auto& [id, held] : held_clips_) total += held.tdfr_bytes.size();
        while (total > cfg_.max_held_bytes) {
            const auto worst = std::max_element(
                held_clips_.begin(), held_clips_.end(), [](const auto& a, const auto& b) {
                    if (a.second.priority != b.second.priority) return a.second.priority < b.second.priority;
                    return a.second.window_end_ms > b.second.window_end_ms;
                });
            total -= worst->second.tdfr_bytes.size();
            // The engine may still count the clip as in flight; the expiry check then requeues it.
            in_flight_.try_emplace(worst->first, Clock::now());
            held_clips_.erase(worst);
        }
    }

    /// NACK a clip that was out for delivery. Returns `true` when it will be offered again, by the
    /// engine or from the held copy.
    [[nodiscard]] Result<bool> nack_or_keep_held_locked(const std::string& clip_id) {
        auto returned = db_.flight_nack_clip(clip_id);
        if (returned && returned.value()) {
            note_requeued_locked(clip_id);
            held_clips_.erase(clip_id);
            return true;
        }
        if (held_clips_.contains(clip_id)) return true;
        // Evicted, unless this is a repeated NACK of a clip that is already back in the queue.
        if (const auto it = seen_clips_.find(clip_id); returned && it != seen_clips_.end() && !it->second.queued) {
            seen_clips_.erase(it);
        }
        return returned;
    }

    void requeue_held_clips_locked() {
        for (auto it = held_clips_.begin(); it != held_clips_.end();) {
            if (!in_flight_.contains(it->first)) {
                auto returned = db_.flight_nack_clip(it->first);
                if (returned && returned.value()) {
                    note_requeued_locked(it->first);
                    it = held_clips_.erase(it);
                    continue;
                }
            }
            ++it;
        }
    }

    /// A plain drain skips every clip larger than its budget, so a large urgent clip would wait
    /// behind smaller, less urgent ones. Append drained clips until nothing more urgent can be left
    /// in the queue; `select_batch_locked` gives back what is not sent now.
    ///
    /// The engine offers no way to list its queue, and draining all of it copies up to 128 MiB while
    /// sensor callbacks wait. But it returns the most urgent clip that fits the budget first. So a
    /// drain with the size of the largest clip not seen yet also tells how urgent the other ones can
    /// be at most, and a clip that was seen before is drained with just its own size.
    void probe_for_urgent_clips_locked(std::vector<FlightClip>& batch, size_t max_bytes) {
        for (const auto& clip : batch) note_drained_locked(clip);
        // The clips in `batch` have already left the queue: an error here must not discard them.
        auto stats = db_.flight_stats();
        if (!stats) return;
        note_sealed_clips_locked(stats.value());
        auto queued = detail::extract_json_i64(stats.value(), "upload_queue_clips").value_or(0);
        int best = batch.empty() ? kNoPriority : batch.front().priority;
        // Drains with `budget` and returns the priority of the most urgent clip that fitted.
        const auto drain_more = [&](size_t budget) -> std::optional<int> {
            auto more = db_.flight_drain_clips(budget);
            if (!more) return std::nullopt;
            const int first = more.value().empty() ? kNoPriority : more.value().front().priority;
            for (auto& clip : more.value()) {
                note_drained_locked(clip);
                --queued;
                batch.push_back(std::move(clip));
            }
            best = std::min(best, first);
            return first;
        };
        if (new_clips_ > 0) {
            int first = best;
            if (best > 0 && queued > 0 && new_bytes_ > max_bytes) {
                const auto found = drain_more(new_bytes_);
                if (!found) return;
                first = std::min(first, *found);
            }
            largest_unseen_ = std::max(largest_unseen_, new_bytes_);
            unseen_priority_ = std::min(unseen_priority_, first);
            new_clips_ = 0;
            new_bytes_ = 0;
        }
        if (best > unseen_priority_ && queued > 0 && largest_unseen_ > max_bytes) {
            const auto found = drain_more(largest_unseen_);
            if (!found) return;
            unseen_priority_ = *found;
        }
        while (queued > 0) {
            auto next = seen_clips_.end();
            for (auto it = seen_clips_.begin(); it != seen_clips_.end(); ++it) {
                if (it->second.queued && it->second.priority < best &&
                    (next == seen_clips_.end() || it->second.priority < next->second.priority)) {
                    next = it;
                }
            }
            if (next == seen_clips_.end()) break;
            const auto id = next->first;
            const auto clip = next->second;
            if (!drain_more(clip.bytes)) return;
            // Not returned: it only lacked room beside a clip that is at least as urgent.
            if (const auto after = seen_clips_.find(id); after != seen_clips_.end() && after->second.queued) {
                forget_locked(after);
            }
        }
        for (size_t probe = max_bytes; batch.empty() && queued > 0 && probe < kMaxClipBytes;) {
            probe = probe > kMaxClipBytes / 2 ? kMaxClipBytes : probe * 2;
            if (!drain_more(probe)) return;
        }
        const auto queued_seen = std::count_if(seen_clips_.begin(), seen_clips_.end(), [](const auto& entry) {
            return entry.second.queued;
        });
        if (queued <= queued_seen) {
            largest_unseen_ = 0;
            unseen_priority_ = kNoPriority;
        }
    }

    /// Learn about clips left by an earlier run. This can copy the whole queue, so it is done before
    /// the first sensor callback.
    void look_through_restored_queue() {
        std::lock_guard<std::mutex> lk(mu_);
        std::vector<FlightClip> restored;
        largest_unseen_ = kMaxClipBytes;
        unseen_priority_ = 0;
        probe_for_urgent_clips_locked(restored, 1);
        for (auto& clip : restored) requeue_or_hold_locked(std::move(clip));
    }

    void note_sealed_clips_locked(const std::string& stats) {
        const auto read = [&stats](const char* key) {
            return std::max<int64_t>(0, detail::extract_json_i64(stats, key).value_or(0));
        };
        const auto sealed = read("clips_frozen");
        const auto sealed_bytes = read("frozen_sealed_bytes_total");
        const auto evicted = read("clips_evicted_low_priority");
        new_clips_ += std::max<int64_t>(0, sealed - sealed_clips_total_);
        // Together the clips sealed since the last call have this size, so none of them is larger.
        const auto added_bytes = static_cast<size_t>(std::max<int64_t>(0, sealed_bytes - sealed_bytes_total_));
        new_bytes_ = std::max(new_bytes_, std::min(added_bytes, kMaxClipBytes));
        if (evicted != evicted_total_) {
            // Any clip in the queue may be gone. Forgetting them all also keeps the list short.
            for (auto it = seen_clips_.begin(); it != seen_clips_.end();) {
                it = it->second.queued ? forget_locked(it) : std::next(it);
            }
        }
        sealed_clips_total_ = sealed;
        sealed_bytes_total_ = sealed_bytes;
        evicted_total_ = evicted;
    }

    void note_drained_locked(const FlightClip& clip) {
        seen_clips_.insert_or_assign(
            detail_ros2::normalize_clip_id(clip.clip_id),
            SeenClip{clip.priority, clip.tdfr_bytes.size(), false}
        );
    }

    void note_requeued_locked(const std::string& id) {
        if (const auto it = seen_clips_.find(id); it != seen_clips_.end()) {
            it->second.queued = true;
        } else {
            largest_unseen_ = kMaxClipBytes;
            unseen_priority_ = 0;
        }
    }

    using SeenClips = std::map<std::string, SeenClip, std::less<>>;

    /// Treat a clip that may still be in the queue as not seen.
    SeenClips::iterator forget_locked(SeenClips::iterator it) {
        largest_unseen_ = std::max(largest_unseen_, it->second.bytes);
        unseen_priority_ = std::min(unseen_priority_, it->second.priority);
        return seen_clips_.erase(it);
    }

    /// Choose what to send from the drained clips and the held clips that are not out for delivery,
    /// by the engine's rules: most urgent first, only the first clip may exceed the budget, and
    /// nothing passes a more urgent clip that has to wait for the next batch. The rest goes back.
    void select_batch_locked(std::vector<FlightClip>& batch, size_t max_bytes) {
        std::vector<std::pair<const FlightClip*, bool>> candidates;  // clip, held
        for (const auto& [id, clip] : held_clips_) {
            if (!in_flight_.contains(id)) candidates.emplace_back(&clip, true);
        }
        size_t drained_bytes = 0;
        for (const auto& clip : batch) drained_bytes += clip.tdfr_bytes.size();
        if (candidates.empty() && drained_bytes <= max_bytes) return;
        const std::vector<FlightClip> drained = std::exchange(batch, {});
        for (const auto& clip : drained) candidates.emplace_back(&clip, false);
        std::stable_sort(candidates.begin(), candidates.end(), [](const auto& a, const auto& b) {
            return a.first->priority < b.first->priority;
        });
        size_t used = 0;
        int waiting_priority = kNoPriority;
        std::vector<FlightClip> left_over;
        for (const auto& [clip, held] : candidates) {
            const size_t size = clip->tdfr_bytes.size();
            const bool fits = used < max_bytes && size <= max_bytes - used;
            if (batch.empty() || (fits && clip->priority <= waiting_priority)) {
                batch.push_back(*clip);
                used += size;
                continue;
            }
            if (size <= max_bytes) waiting_priority = std::min<int>(waiting_priority, clip->priority);
            if (!held) left_over.push_back(*clip);
        }
        // Last, because holding a clip may drop others from `held_clips_`.
        for (auto& clip : left_over) requeue_or_hold_locked(std::move(clip));
    }

    [[nodiscard]] Result<std::string> on_imu_impl(
        int64_t timestamp_ms,
        std::optional<int64_t> original_stamp_ms,
        std::optional<int64_t> accepted_lag_ms,
        const ImuSample& sample
    ) {
        std::lock_guard<std::mutex> lk(mu_);
        if (!std::isfinite(sample.accel_x) || !std::isfinite(sample.accel_y) || !std::isfinite(sample.accel_z) ||
            !std::isfinite(sample.gyro_x) || !std::isfinite(sample.gyro_y) || !std::isfinite(sample.gyro_z)) {
            return detail::non_finite("imu");
        }
        if (accepted_lag_ms) accepted_sensor_lags_ms_["imu"] = *accepted_lag_ms;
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
        std::map<std::string, double> metrics{
            {"imu_accel_mag_mps2", accel_mag},
            {"imu_accel_x", sample.accel_x},
            {"imu_gyro_z", sample.gyro_z},
        };
        if (original_stamp_ms.has_value()) {
            metrics["original_stamp_ms"] = static_cast<double>(*original_stamp_ms);
        }
        auto recorded = db_.flight_ingest_frame_text(timestamp_ms, "imu", payload, metrics);
        if (!recorded) return recorded.error();
        if (!sensor_rc) return sensor_rc.error();
        return recorded;
    }

    [[nodiscard]] Result<std::string> on_odometry_impl(
        int64_t timestamp_ms,
        std::optional<int64_t> original_stamp_ms,
        std::optional<int64_t> accepted_lag_ms,
        const OdometrySample& odom
    ) {
        std::lock_guard<std::mutex> lk(mu_);
        const double speed = std::hypot(odom.vel_x, odom.vel_y);
        if (!std::isfinite(odom.pos_x) || !std::isfinite(odom.pos_y) || !std::isfinite(odom.pos_z) ||
            !std::isfinite(odom.vel_x) || !std::isfinite(odom.vel_y) || !std::isfinite(odom.yaw_rate_rps) ||
            !std::isfinite(speed)) {
            return detail::non_finite("odometry");
        }
        if (accepted_lag_ms) accepted_sensor_lags_ms_["odometry"] = *accepted_lag_ms;
        const std::string payload =
            "odom:" + detail::format_number(odom.pos_x) + "," +
            detail::format_number(odom.pos_y) + ",v=" + detail::format_number(speed);
        std::map<std::string, double> metrics{
            {"ego_speed_mps", speed},
            {"yaw_rate_rps", odom.yaw_rate_rps},
        };
        if (original_stamp_ms.has_value()) {
            metrics["original_stamp_ms"] = static_cast<double>(*original_stamp_ms);
        }
        return db_.flight_ingest_frame_text(timestamp_ms, "can_bus", payload, metrics);
    }

    [[nodiscard]] Result<std::string> on_camera_frame_impl(
        int64_t timestamp_ms,
        std::optional<int64_t> original_stamp_ms,
        std::optional<int64_t> accepted_lag_ms,
        uint8_t camera_id,
        uint32_t width,
        uint32_t height,
        std::span<const std::byte> image_bytes,
        std::string_view format
    ) {
        std::lock_guard<std::mutex> lk(mu_);
        if (accepted_lag_ms) accepted_sensor_lags_ms_["camera"] = *accepted_lag_ms;
        std::map<std::string, double> metrics{
            {"camera_width", static_cast<double>(width)},
            {"camera_height", static_cast<double>(height)},
        };
        if (original_stamp_ms.has_value()) {
            metrics["original_stamp_ms"] = static_cast<double>(*original_stamp_ms);
        }
        auto recorded = db_.flight_ingest_frame(
            timestamp_ms,
            "camera:" + std::to_string(camera_id),
            image_bytes,
            metrics,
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

    [[nodiscard]] Result<std::string> on_lidar_scan_impl(
        int64_t timestamp_ms,
        std::optional<int64_t> original_stamp_ms,
        std::optional<int64_t> accepted_lag_ms,
        std::span<const std::byte> pointcloud_bytes,
        double min_obstacle_dist_m,
        double ttc_s
    ) {
        std::lock_guard<std::mutex> lk(mu_);
        if (accepted_lag_ms) accepted_sensor_lags_ms_["lidar"] = *accepted_lag_ms;
        std::map<std::string, double> metrics{
            {"min_obstacle_dist_m", min_obstacle_dist_m},
            {"ttc_s", ttc_s},
        };
        if (original_stamp_ms.has_value()) {
            metrics["original_stamp_ms"] = static_cast<double>(*original_stamp_ms);
        }
        return db_.flight_ingest_frame(timestamp_ms, "lidar", pointcloud_bytes, metrics);
    }

    RecorderConfig cfg_;
    EdgeDb db_;
    std::string startup_policy_notice_;
    int64_t last_dropped_ = 0;
    int64_t last_evicted_ = 0;
    std::map<uint8_t, std::string> last_camera_hash_;
    std::map<std::string, Clock::time_point, std::less<>> in_flight_;
    // Copies of drained clips that are neither ACKed nor back in the engine's queue, by normalized
    // clip ID. Those without an `in_flight_` entry are offered again by the next drain.
    std::map<std::string, FlightClip, std::less<>> held_clips_;
    static constexpr size_t kMaxClipBytes = 128 * 1024 * 1024;
    static constexpr int kNoPriority = 256;
    // What is known about the engine's upload queue, see `probe_for_urgent_clips_locked`.
    SeenClips seen_clips_;
    size_t largest_unseen_ = 0;        // no clip that was looked for but not seen is larger,
    int unseen_priority_ = kNoPriority;  // or more urgent
    int64_t new_clips_ = 0;            // sealed since the last look
    size_t new_bytes_ = 0;             // and none of them is larger
    int64_t sealed_clips_total_ = 0;
    int64_t sealed_bytes_total_ = 0;
    int64_t evicted_total_ = 0;
    std::map<std::string, int64_t, std::less<>> accepted_sensor_lags_ms_;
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
        const int64_t raw_ack_timeout_ms =
            declare_parameter<int64_t>("upload_ack_timeout_ms", 30'000);
        if (raw_ack_timeout_ms <= 0 || raw_ack_timeout_ms > 86'400'000) {
            throw std::invalid_argument("upload_ack_timeout_ms must be between 1 and 86400000");
        }
        cfg.upload_ack_timeout = std::chrono::milliseconds(raw_ack_timeout_ms);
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
        cfg.apply_ring_limits = declare_parameter<bool>("apply_ring_limits", false);

        const int64_t raw_past_skew = declare_parameter<int64_t>("max_sensor_past_skew_ms", 2'000);
        const int64_t raw_future_skew = declare_parameter<int64_t>("max_sensor_future_skew_ms", 1'000);
        if (raw_past_skew < 0 || raw_future_skew < 0) {
            throw std::invalid_argument("sensor skew parameters must be >= 0");
        }
        cfg.max_sensor_past_skew_ms = raw_past_skew;
        cfg.max_sensor_future_skew_ms = raw_future_skew;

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
        const int64_t raw_held_bytes =
            declare_parameter<int64_t>("max_held_bytes", 128 * 1024 * 1024);
        if (raw_held_bytes < 0) {
            throw std::invalid_argument("max_held_bytes parameter must be >= 0");
        }
        cfg.max_held_bytes = static_cast<size_t>(raw_held_bytes);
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
        if (!core_->startup_policy_notice().empty()) {
            RCLCPP_WARN(get_logger(), "Startup policy notice: %s", core_->startup_policy_notice().c_str());
        }
        if (auto st = core_->flight_stats()) {
            const auto eff_bytes = detail::extract_json_i64(st.value(), "max_ring_bytes").value_or(0);
            const auto eff_ms = detail::extract_json_i64(st.value(), "max_ring_duration_ms").value_or(0);
            RCLCPP_INFO(
                get_logger(),
                "Effective flight ring limits: max_ring_bytes=%lld max_ring_duration_ms=%lld",
                static_cast<long long>(eff_bytes),
                static_cast<long long>(eff_ms)
            );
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
                } else if (!r.value()) {
                    RCLCPP_WARN(
                        get_logger(),
                        "Clip ACK ignored for '%s' (already acknowledged or unknown clip_id)",
                        msg->data.c_str()
                    );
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
                bool replaced = false;
                auto r = core_->on_imu_at(raw_stamp_to_ms(msg->header.stamp), now_ms(), s, &replaced);
                if (replaced) warn_replaced_stamp();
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
                bool replaced = false;
                auto r = core_->on_odometry_at(raw_stamp_to_ms(msg->header.stamp), now_ms(), o, &replaced);
                if (replaced) warn_replaced_stamp();
                if (!r) RCLCPP_WARN(get_logger(), "Odometry ingest error: %s", r.error().message.c_str());
            });

        cam_sub_ = create_subscription<sensor_msgs::msg::Image>(
            cam_topic, rclcpp::SensorDataQoS(),
            [this](const sensor_msgs::msg::Image::SharedPtr msg) {
                std::span<const std::byte> bytes(
                    reinterpret_cast<const std::byte*>(msg->data.data()), msg->data.size()
                );
                bool replaced = false;
                auto r = core_->on_camera_frame_at(
                    raw_stamp_to_ms(msg->header.stamp), now_ms(), 0, msg->width, msg->height, bytes, msg->encoding, &replaced
                );
                if (replaced) warn_replaced_stamp();
                if (!r) RCLCPP_WARN(get_logger(), "Camera ingest error: %s", r.error().message.c_str());
            });

        lidar_sub_ = create_subscription<sensor_msgs::msg::PointCloud2>(
            lidar_topic, rclcpp::SensorDataQoS(),
            [this](const sensor_msgs::msg::PointCloud2::SharedPtr msg) {
                std::span<const std::byte> bytes(
                    reinterpret_cast<const std::byte*>(msg->data.data()), msg->data.size()
                );
                bool replaced = false;
                auto r = core_->on_lidar_scan_at(
                    raw_stamp_to_ms(msg->header.stamp), now_ms(), bytes, 10.0, 5.0, &replaced
                );
                if (replaced) warn_replaced_stamp();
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
    static int64_t raw_stamp_to_ms(const builtin_interfaces::msg::Time& stamp) {
        return static_cast<int64_t>(stamp.sec) * 1000LL +
               static_cast<int64_t>(stamp.nanosec) / 1'000'000LL;
    }

    int64_t now_ms() {
        return now().nanoseconds() / 1'000'000;
    }

    void warn_replaced_stamp() {
        RCLCPP_WARN_THROTTLE(
            get_logger(),
            *get_clock(),
            5000,
            "Using receipt time for a sensor stamp outside max_sensor_past_skew_ms/max_sensor_future_skew_ms "
            "bounds (original_stamp_ms preserved)"
        );
    }

    void drain_and_publish_clips() {
        auto expired = core_->requeue_expired(TrajectDbRecorderCore::Clock::now());
        if (!expired) {
            RCLCPP_WARN(get_logger(), "Clip retry error: %s", expired.error().message.c_str());
        } else if (expired.value()) {
            RCLCPP_WARN(get_logger(), "Requeued %zu clips awaiting confirmation", expired.value());
        }
        auto deltas = core_->poll_queue_loss_deltas();
        if (deltas) {
            if (deltas.value().dropped > 0) {
                RCLCPP_WARN(get_logger(), "Recorder dropped %lld low-priority clips since the previous check",
                            static_cast<long long>(deltas.value().dropped));
            }
            if (deltas.value().evicted > 0) {
                RCLCPP_WARN(get_logger(), "Recorder evicted %lld low-priority clips for urgent triggers since the previous check",
                            static_cast<long long>(deltas.value().evicted));
            }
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
#include <csignal>
#include <sys/resource.h>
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

#ifndef _WIN32
// Makes every write that would grow a file past the current WAL size fail, like a full disk.
class FullDisk {
public:
    explicit FullDisk(const std::string& wal_path) {
        previous_handler_ = std::signal(SIGXFSZ, SIG_IGN);
        require(::getrlimit(RLIMIT_FSIZE, &previous_) == 0, "read file size limit");
        rlimit full = previous_;
        full.rlim_cur = static_cast<rlim_t>(std::filesystem::file_size(wal_path));
        require(::setrlimit(RLIMIT_FSIZE, &full) == 0, "set file size limit");
    }
    ~FullDisk() {
        (void)::setrlimit(RLIMIT_FSIZE, &previous_);
        (void)std::signal(SIGXFSZ, previous_handler_);
    }
    FullDisk(const FullDisk&) = delete;
    FullDisk& operator=(const FullDisk&) = delete;

private:
    rlimit previous_{};
    void (*previous_handler_)(int) = SIG_DFL;
};
#endif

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


    // Hardening checks: (case-insensitive/late/post-restart ACK), (explicit ring limits
    // & startup policy notice), (production sensor timestamp normalization), (oversized P0 over P2),
    // (clips_evicted_low_priority deltas), and bounded upload_ack_timeout.
    {
        RecorderConfig base_cfg = cfg;
        base_cfg.max_store_bytes = 256 * 1024 * 1024;

        // upload_ack_timeout > 24h rejected.
        RecorderConfig bad_timeout = base_cfg;
        bad_timeout.db_path = (tmp_dir / "bad_timeout.tedge").string();
        bad_timeout.upload_ack_timeout = std::chrono::hours(25);
        require(!TrajectDbRecorderCore::create(bad_timeout), "upload_ack_timeout > 24h must fail");

        // explicit apply_ring_limits overrides active policy ring duration; anti-rollback notice recorded.
        RecorderConfig override_cfg = base_cfg;
        override_cfg.db_path = (tmp_dir / "ros2_robot.tedge").string();
        override_cfg.apply_ring_limits = true;
        override_cfg.max_ring_duration_ms = 45'000;
        auto ov_core = TrajectDbRecorderCore::create(override_cfg).value();
        auto ov_state = ov_core->flight_stats().value();
        require(detail::extract_json_i64(ov_state, "max_ring_duration_ms") == 45'000,
                "explicit apply_ring_limits must override stored policy ring duration");
        require(!ov_core->startup_policy_notice().empty(),
                "anti-rollback skipped startup policy must populate startup_policy_notice");

        // production on_camera_frame_at preserves 1.5s delayed frame; on_imu_at replaces far-future stamp.
        bool cam_replaced = true;
        std::vector<std::byte> delayed_cam(16, std::byte{0x11});
        require(ov_core->on_camera_frame_at(100'000 - 1'500, 100'000, 0, 2, 2, delayed_cam, "rgba8", &cam_replaced).has_value(),
                "1.5s delayed camera frame via on_camera_frame_at must succeed");
        require(!cam_replaced, "1.5s delayed camera frame within ring duration must NOT be clobbered");

        bool imu_replaced = false;
        require(ov_core->on_imu_at(2'147'483'647'000LL, 100'500, ImuSample{0.1, 0.2, 9.81, 0.0, 0.0, 0.0}, &imu_replaced).has_value(),
                "far-future IMU frame via on_imu_at must succeed with normalized receipt time");
        require(imu_replaced, "far-future IMU stamp must be marked replaced");

        const std::string delayed_imu_policy =
            R"({"policy_id":"delayed-imu","version":1,"fleet_id":"fleet-ros2","vehicle_or_node_id":"robot-humble-01",)"
            R"("rules":[{"rule_id":"imu_metric","priority":0,"pre_trigger_ms":5000,"post_trigger_ms":5000,)"
            R"("cooldown_ms":0,"max_clips_per_hour":60,"condition":{"type":"metric_threshold","metric":"imu_accel_mag_mps2","op":">","value":20.0}}]})";

        // A far-behind IMU clock is replaced with receipt time, so the trigger remains
        // open until the final receive-time frame and does not seal an incomplete one early.
        {
            RecorderConfig delayed_cfg = base_cfg;
            delayed_cfg.db_path = (tmp_dir / "delayed_imu.tedge").string();
            delayed_cfg.max_ring_duration_ms = 30'000;
            delayed_cfg.max_store_bytes = 256 * 1024 * 1024;
            delayed_cfg.initial_policy_json = delayed_imu_policy;
            auto delayed = TrajectDbRecorderCore::create(delayed_cfg).value();
            bool replaced = false;
            require(delayed->on_imu_at(90'000, 100'000, ImuSample{30.0, 0.0, 0.0, 0.0, 0.0, 0.0}, &replaced).has_value(),
                    "delayed IMU trigger must ingest");
            require(replaced, "10 second delayed IMU stamp must use receipt time");
            require(delayed->periodic_flush(100'500).has_value(), "early delayed IMU flush");
            require(delayed->drain_encrypted_clips(delayed_cfg.upload_budget_bytes).value().empty(),
                    "delayed IMU clip stays open before the receive-time window end");
            for (const int64_t now_ms : {101'000LL, 102'000LL, 103'000LL, 104'000LL}) {
                // Below the trigger threshold, so these frames do not extend the clip window.
                require(delayed->on_imu_at(now_ms - 10'000, now_ms,
                                           ImuSample{0.0, 0.0, 9.81, 0.0, 0.0, 0.0}).has_value(),
                        "delayed IMU frame must ingest");
            }
            require(delayed->periodic_flush(105'000).has_value(), "close delayed IMU clip");
            auto delayed_clips = delayed->drain_encrypted_clips(delayed_cfg.upload_budget_bytes).value();
            require(delayed_clips.size() == 1 && delayed_clips[0].frame_count == 5 &&
                    delayed_clips[0].window_end_ms == 105'000,
                    "delayed IMU clip keeps all five receive-time frames");
        }

        // A disengagement event shares receive time with a sensor clock that is ten seconds behind.
        {
            RecorderConfig disengage_cfg = base_cfg;
            disengage_cfg.db_path = (tmp_dir / "delayed_disengagement.tedge").string();
            disengage_cfg.max_ring_duration_ms = 30'000;
            disengage_cfg.max_store_bytes = 256 * 1024 * 1024;
            disengage_cfg.initial_policy_json =
                R"({"policy_id":"delayed-disengagement","version":1,"fleet_id":"fleet-ros2","vehicle_or_node_id":"robot-humble-01",)"
                R"("rules":[{"rule_id":"override","priority":0,"pre_trigger_ms":5000,"post_trigger_ms":2000,)"
                R"("cooldown_ms":0,"max_clips_per_hour":60,"condition":{"type":"human_steering_override","min_torque_nm":4.5}}]})";
            auto disengage = TrajectDbRecorderCore::create(disengage_cfg).value();
            for (const int64_t now_ms : {200'000LL, 201'000LL, 202'000LL, 203'000LL, 204'000LL}) {
                require(disengage->on_imu_at(now_ms - 10'000, now_ms,
                                             ImuSample{0.0, 0.0, 9.81, 0.0, 0.0, 0.0}).has_value(),
                        "disengagement pre-frame must ingest");
            }
            require(disengage->on_disengagement(204'500, 8.0, 4.5, "x").has_value(),
                    "disengagement event must ingest");
            require(disengage->periodic_flush(206'500).has_value(), "close disengagement clip");
            auto disengagement_clips = disengage->drain_encrypted_clips(disengage_cfg.upload_budget_bytes).value();
            require(disengagement_clips.size() == 1 && disengagement_clips[0].frame_count == 6 &&
                    disengagement_clips[0].priority == 0,
                    "disengagement clip keeps all six frames");
        }

        // A valid 1.5 second lag is retained, and periodic_flush waits for that lag before sealing.
        {
            RecorderConfig lag_cfg = base_cfg;
            lag_cfg.db_path = (tmp_dir / "accepted_sensor_lag.tedge").string();
            lag_cfg.max_ring_duration_ms = 30'000;
            lag_cfg.max_store_bytes = 256 * 1024 * 1024;
            lag_cfg.initial_policy_json = delayed_imu_policy;
            auto lag = TrajectDbRecorderCore::create(lag_cfg).value();
            bool replaced = true;
            require(lag->on_imu_at(298'500, 300'000,
                                   ImuSample{30.0, 0.0, 0.0, 0.0, 0.0, 0.0}, &replaced).has_value(),
                    "accepted-lag IMU trigger must ingest");
            require(!replaced, "1.5 second IMU lag remains on sensor time");
            require(lag->periodic_flush(303'600).has_value(), "flush before accepted lag elapsed");
            require(lag->drain_encrypted_clips(lag_cfg.upload_budget_bytes).value().empty(),
                    "accepted-lag clip remains open before its sensor-time end");
            require(lag->periodic_flush(305'000).has_value(), "flush after accepted lag elapsed");
            auto lag_clips = lag->drain_encrypted_clips(lag_cfg.upload_budget_bytes).value();
            require(lag_clips.size() == 1 && lag_clips[0].window_end_ms == 303'500,
                    "accepted sensor lag delays clip closure without changing its end");
        }

        // uppercase ACK, late ACK after requeue_expired, and unknown ACK returns false.
        RecorderConfig ack_cfg = base_cfg;
        ack_cfg.db_path = (tmp_dir / "ack_norm.tedge").string();
        auto ack_core = TrajectDbRecorderCore::create(ack_cfg).value();
        require(ack_core->on_disengagement(30'000, 8.5, 5.0, "ack_test").has_value(), "trigger ack_test clip");
        require(ack_core->periodic_flush(32'000).has_value(), "close ack_test clip");
        auto drained = ack_core->drain_encrypted_clips(1024 * 1024).value();
        require(drained.size() == 1, "drain 1 clip for ACK test");
        const auto cid = drained[0].clip_id;
        // Expire in-flight lease so clip is requeued, then send late UPPERCASE ACK!
        const auto t_exp = TrajectDbRecorderCore::Clock::now() + ack_cfg.upload_ack_timeout + std::chrono::seconds(1);
        require(ack_core->requeue_expired(t_exp).value() == 1, "requeue expired clip");
        std::string upper_cid = cid;
        for (char& ch : upper_cid) {
            if (ch >= 'a' && ch <= 'f') ch = static_cast<char>(ch - 'a' + 'A');
        }
        require(ack_core->ack_clip("  " + upper_cid + "\n").value(),
                "late uppercase ACK after requeue_expired must still succeed");
        require(!ack_core->ack_clip(cid).value(), "duplicate ACK after late ACK must return false");
        require(!ack_core->ack_clip("0000000000000000000000000000000000000000000000000000000000000000").value(),
                "unknown clip ACK must return false");
        require(ack_core->drain_encrypted_clips(1024 * 1024).value().empty(),
                "late-ACKed clip must not be re-delivered");

        // Oversized P0 clip + small P2 clip -> drain with 1 MiB budget delivers oversized P0 FIRST!
        RecorderConfig prio_cfg = base_cfg;
        prio_cfg.db_path = (tmp_dir / "oversized_p0.tedge").string();
        prio_cfg.max_ring_bytes = 16 * 1024 * 1024;
        prio_cfg.upload_budget_bytes = 1 * 1024 * 1024;
        prio_cfg.initial_policy_json =
            R"({"policy_id":"prio-b5","version":1,"fleet_id":"fleet-ros2","vehicle_or_node_id":"robot-b5",)"
            R"("max_ring_bytes":16777216,"max_ring_duration_ms":30000,"compress_clips":false,"rules":[)"
            R"({"rule_id":"p0_disengage","priority":0,"pre_trigger_ms":2000,"post_trigger_ms":500,)"
            R"("cooldown_ms":100,"max_clips_per_hour":60,)"
            R"("condition":{"type":"human_steering_override","min_torque_nm":4.5}},)"
            R"({"rule_id":"p2_shadow","priority":2,"pre_trigger_ms":1000,"post_trigger_ms":500,)"
            R"("cooldown_ms":100,"max_clips_per_hour":60,)"
            R"("condition":{"type":"shadow_policy_divergence","min_l2":0.8,"consecutive_frames":2}}]})";
        auto prio_core = TrajectDbRecorderCore::create(prio_cfg).value();
        // Seal small P2 clip first
        require(prio_core->on_shadow_policy_output(10'000, 0.95, "s1").has_value(), "p2 s1");
        require(prio_core->on_shadow_policy_output(10'100, 0.95, "s2").has_value(), "p2 s2");
        require(prio_core->periodic_flush(12'000).has_value(), "seal small p2 clip");
        // Seal oversized (>2 MiB) P0 clip second
        std::vector<std::byte> big_scan(2 * 1024 * 1024 + 262144, std::byte{0x5a});
        require(prio_core->on_lidar_scan(20'000, big_scan, 9.0, 2.5).has_value(), "big scan");
        require(prio_core->on_disengagement(20'500, 9.0, 5.0, "big_p0").has_value(), "big p0 trigger");
        require(prio_core->periodic_flush(22'000).has_value(), "seal big p0 clip");

        auto first_batch = prio_core->drain_encrypted_clips(1 * 1024 * 1024).value();
        require(first_batch.size() == 1 && first_batch[0].priority == 0 &&
                first_batch[0].tdfr_bytes.size() > 1 * 1024 * 1024,
                "oversized P0 clip must be delivered before smaller P2 clip");
        require(prio_core->ack_clip(first_batch[0].clip_id).value(), "ack big p0");
        auto second_batch = prio_core->drain_encrypted_clips(1 * 1024 * 1024).value();
        require(second_batch.size() == 1 && second_batch[0].priority == 2,
                "smaller P2 clip must still be delivered after P0");

        // The same with less urgent clips of every size in front of the P0 clip, also when they are
        // sealed after it, and with a backlog of them larger than the budget.
        for (const bool urgent_first : {true, false}) {
            RecorderConfig mix_cfg = prio_cfg;
            mix_cfg.db_path = (tmp_dir / (urgent_first ? "mix_a.tedge" : "mix_b.tedge")).string();
            mix_cfg.initial_policy_json.replace(mix_cfg.initial_policy_json.find("16777216"), 8, "33554432");
            auto core = TrajectDbRecorderCore::create(mix_cfg).value();
            int64_t ts = 10'000;
            const auto seal_urgent = [&] {
                ts += 40'000;
                const std::vector<std::byte> scan(5 * 1024 * 1024, std::byte{0x51});
                require(core->on_lidar_scan(ts, scan, 9.0, 2.5).has_value(), "mixed p0 scan");
                require(core->on_disengagement(ts + 100, 9.0, 5.0, "mixed").has_value(), "mixed p0");
                require(core->periodic_flush(ts + 2'000).has_value(), "seal mixed p0");
            };
            if (urgent_first) seal_urgent();
            for (const size_t kib : {300, 1536, 300, 300, 300, 300, 2560}) {
                ts += 40'000;
                const std::vector<std::byte> scan(kib * 1024, std::byte{0x52});
                require(core->on_lidar_scan(ts, scan, 9.0, 2.5).has_value(), "mixed p2 scan");
                require(core->on_shadow_policy_output(ts + 100, 0.95, "m1").has_value(), "mixed p2 frame 1");
                require(core->on_shadow_policy_output(ts + 200, 0.95, "m2").has_value(), "mixed p2 frame 2");
                require(core->periodic_flush(ts + 2'000).has_value(), "seal mixed p2");
            }
            if (!urgent_first) seal_urgent();
            const auto refused = core->drain_encrypted_clips(1 * 1024 * 1024).value();
            require(refused.size() == 1 && refused[0].priority == 0, "the oversized P0 clip goes out first");
            require(core->nack_clip(refused[0].clip_id).value(), "NACK requeues the P0 clip");
            require(!core->nack_clip(refused[0].clip_id).value(), "a repeated NACK changes nothing");
            size_t delivered = 0;
            for (int tick = 0; tick < 8 && delivered < 8; ++tick) {
                auto batch = core->drain_encrypted_clips(1 * 1024 * 1024).value();
                size_t bytes = 0;
                for (const auto& clip : batch) bytes += clip.tdfr_bytes.size();
                require(!batch.empty() && (batch.size() == 1 || bytes <= 1024 * 1024),
                        "a batch keeps the budget unless one clip alone exceeds it");
                require((batch[0].priority == 0) == (tick == 0), "the oversized P0 clip goes out first");
                for (const auto& clip : batch) {
                    require(core->ack_clip(clip.clip_id).value(), "ack mixed clip");
                    ++delivered;
                }
            }
            require(delivered == 8, "every mixed clip is delivered once");
        }

#ifndef _WIN32
        // A drained clip survives a NACK that cannot be logged and a NACK that returns 0 because the
        // engine evicted its copy in the meantime.
        {
            RecorderConfig hold_cfg = prio_cfg;
            hold_cfg.db_path = (tmp_dir / "held_clips.tedge").string();
            hold_cfg.initial_policy_json.replace(
                hold_cfg.initial_policy_json.find("\"compress_clips\""), 0, "\"max_frozen_clips\":2,");
            auto core = TrajectDbRecorderCore::create(hold_cfg).value();
            require(core->on_shadow_policy_output(10'000, 0.95, "h1").has_value(), "held p2 frame 1");
            require(core->on_shadow_policy_output(10'100, 0.95, "h2").has_value(), "held p2 frame 2");
            require(core->periodic_flush(12'000).has_value(), "seal held p2");
            require(core->on_lidar_scan(20'000, big_scan, 9.0, 2.5).has_value(), "held big scan");
            require(core->on_disengagement(20'500, 9.0, 5.0, "held_p0").has_value(), "held p0 trigger");
            require(core->periodic_flush(22'000).has_value(), "seal held p0");

            constexpr size_t budget = 1024 * 1024;
            std::string p0_id;
            std::vector<FlightClip> held;
            {
                FullDisk full(hold_cfg.db_path + ".wal");
                auto urgent = core->drain_encrypted_clips(budget).value();
                require(urgent.size() == 1 && urgent[0].priority == 0, "escalation still delivers P0 first");
                p0_id = urgent[0].clip_id;
                require(!core->ack_clip(p0_id), "a full disk must refuse the ACK record");
                held = core->drain_encrypted_clips(budget).value();
                require(held.size() == 1 && held[0].priority == 2 && !held[0].tdfr_bytes.empty(),
                        "the P2 clip whose NACK failed must be delivered from the held copy");
                require(core->drain_encrypted_clips(budget).value().empty(),
                        "a held clip that is out for delivery is not sent twice");
                require(core->nack_clip(held[0].clip_id).value(), "NACK of a held clip offers it again");
                require(core->drain_encrypted_clips(budget).value().size() == 1, "held clip is offered again");
            }
            require(core->ack_clip(p0_id).value(), "ack held p0 once the disk has room");

            // Two newer P0 clips fill the two-clip queue and evict the engine's copy of the P2 clip.
            for (const int64_t ts : {30'000, 40'000}) {
                require(core->on_disengagement(ts, 9.0, 5.0, "evict").has_value(), "evicting p0");
                require(core->periodic_flush(ts + 2'000).has_value(), "seal evicting p0");
            }
            require(core->poll_queue_loss_deltas().value().evicted == 1, "engine evicted the in-flight P2");
            const auto later = TrajectDbRecorderCore::Clock::now() + hold_cfg.upload_ack_timeout;
            require(core->requeue_expired(later).value() == 1, "expired held clip is offered again");
            auto rest = core->drain_encrypted_clips(budget).value();
            require(rest.size() == 3 && rest[0].priority == 0 && rest[1].priority == 0,
                    "newer P0 clips stay ahead of the held P2");
            require(rest[2].clip_id == held[0].clip_id && rest[2].tdfr_bytes == held[0].tdfr_bytes,
                    "the evicted P2 clip must be redelivered with identical bytes");
            for (const auto& clip : rest) {
                require(core->ack_clip(clip.clip_id).value(), "first ACK confirms, also for the evicted clip");
                require(!core->ack_clip(clip.clip_id).value(), "repeated ACK is ignored");
            }
            require(core->drain_encrypted_clips(budget).value().empty(), "nothing is left after the ACKs");
        }
#endif

        // A kept clip that needs most of the budget goes out before less urgent clips that would fill
        // it, and the clips that made room for it follow in the next batch.
        {
            RecorderConfig order_cfg = base_cfg;
            order_cfg.db_path = (tmp_dir / "held_order.tedge").string();
            order_cfg.max_ring_bytes = 16 * 1024 * 1024;
            order_cfg.initial_policy_json =
                R"({"policy_id":"order","version":1,"fleet_id":"fleet-ros2","vehicle_or_node_id":"robot-order",)"
                R"("max_ring_bytes":16777216,"max_ring_duration_ms":30000,"compress_clips":false,"max_frozen_clips":4,"rules":[)"
                R"({"rule_id":"p0_disengage","priority":0,"pre_trigger_ms":100,"post_trigger_ms":100,)"
                R"("cooldown_ms":0,"max_clips_per_hour":60,)"
                R"("condition":{"type":"human_steering_override","min_torque_nm":4.5}},)"
                R"({"rule_id":"p1_ttc","priority":1,"pre_trigger_ms":100,"post_trigger_ms":100,)"
                R"("cooldown_ms":0,"max_clips_per_hour":60,)"
                R"("condition":{"type":"metric_threshold","metric":"ttc_s","op":"<","value":1.0}},)"
                R"({"rule_id":"p2_near","priority":2,"pre_trigger_ms":100,"post_trigger_ms":100,)"
                R"("cooldown_ms":0,"max_clips_per_hour":60,)"
                R"("condition":{"type":"metric_threshold","metric":"min_obstacle_dist_m","op":"<","value":1.0}}]})";
            auto core = TrajectDbRecorderCore::create(order_cfg).value();
            constexpr size_t budget = 1024 * 1024;
            int64_t ts = 10'000;
            const auto seal = [&](size_t bytes, double distance_m, double ttc_s) {
                ts += 10'000;
                const std::vector<std::byte> scan(bytes, std::byte{0x33});
                require(core->on_lidar_scan(ts, scan, distance_m, ttc_s).has_value(), "order scan");
                require(core->periodic_flush(ts + 1'000).has_value(), "seal order clip");
            };
            seal(900 * 1024, 9.0, 0.5);
            auto urgent = core->drain_encrypted_clips(budget).value();
            require(urgent.size() == 1 && urgent[0].priority == 1, "P1 clip is out for delivery");
            for (int i = 0; i < 4; ++i) {
                ts += 10'000;
                require(core->on_disengagement(ts, 9.0, 5.0, "evict").has_value(), "order p0");
                require(core->periodic_flush(ts + 1'000).has_value(), "seal order p0");
            }
            require(core->poll_queue_loss_deltas().value().evicted == 1, "engine evicted the P1 clip");
            const auto evicting = core->drain_encrypted_clips(budget).value();
            for (const auto& clip : evicting) {
                require(clip.priority == 0 && core->ack_clip(clip.clip_id).value(), "ack order p0");
            }
            for (int i = 0; i < 4; ++i) seal(200 * 1024 + static_cast<size_t>(i), 0.5, 9.0);
            require(core->nack_clip(urgent[0].clip_id).value(), "P1 upload failed");
            auto next = core->drain_encrypted_clips(budget).value();
            require(next.size() == 1 && next[0].clip_id == urgent[0].clip_id,
                    "the kept P1 clip must not wait behind P2 clips that fill the budget");
            require(core->ack_clip(next[0].clip_id).value(), "ack kept p1");
            auto rest = core->drain_encrypted_clips(budget).value();
            require(rest.size() == 4 && rest[0].priority == 2, "the P2 clips follow in the next batch");
        }

        // clips_evicted_low_priority surfaced via poll_queue_loss_deltas().
        RecorderConfig ev_cfg = base_cfg;
        ev_cfg.initial_policy_json =
            R"({"policy_id":"evict-b6","version":1,"fleet_id":"fleet-ros2","vehicle_or_node_id":"robot-b6",)"
            R"("max_ring_bytes":1048576,"max_ring_duration_ms":30000,"max_frozen_clips":1,"rules":[)"
            R"({"rule_id":"p0_disengage","priority":0,"pre_trigger_ms":1000,"post_trigger_ms":500,)"
            R"("cooldown_ms":0,"max_clips_per_hour":60,)"
            R"("condition":{"type":"human_steering_override","min_torque_nm":4.5}},)"
            R"({"rule_id":"p2_shadow","priority":2,"pre_trigger_ms":1000,"post_trigger_ms":500,)"
            R"("cooldown_ms":0,"max_clips_per_hour":60,)"
            R"("condition":{"type":"shadow_policy_divergence","min_l2":0.8,"consecutive_frames":2}}]})";
        for (const size_t max_held_bytes : {ev_cfg.max_held_bytes, size_t{0}}) {
            ev_cfg.max_held_bytes = max_held_bytes;
            ev_cfg.db_path = (tmp_dir / ("evict_b6_" + std::to_string(max_held_bytes) + ".tedge")).string();
            auto ev_core = TrajectDbRecorderCore::create(ev_cfg).value();
            require(ev_core->on_shadow_policy_output(10'000, 0.95, "e1").has_value(), "ev p2 1");
            require(ev_core->on_shadow_policy_output(10'100, 0.95, "e2").has_value(), "ev p2 2");
            require(ev_core->periodic_flush(12'000).has_value(), "seal ev p2");
            auto ev_p2 = ev_core->drain_encrypted_clips(1024 * 1024).value();
            require(ev_p2.size() == 1 && ev_p2[0].priority == 2, "drain ev p2");
            require(ev_core->on_disengagement(20'000, 9.0, 5.0, "ev_p0").has_value(), "trigger ev p0");
            require(ev_core->periodic_flush(22'000).has_value(), "seal ev p0 (evicts in-flight p2)");
            auto loss = ev_core->poll_queue_loss_deltas().value();
            require(loss.evicted == 1, "poll_queue_loss_deltas must report evicted == 1");

            // The clip was evicted while out for delivery. Without an ACK it is offered again from the
            // recorder's own copy, unless the memory limit leaves no room for one.
            const auto ev_later = TrajectDbRecorderCore::Clock::now() + ev_cfg.upload_ack_timeout;
            const auto refuse = [](const FlightClip&) { return false; };
            if (max_held_bytes == 0) {
                require(ev_core->requeue_expired(ev_later).value() == 0, "no copy is kept beyond the limit");
                require(ev_core->drain_and_deliver_clips(1024 * 1024, refuse).value() == 0, "failed upload");
                require(ev_core->drain_encrypted_clips(1024 * 1024).value().size() == 1, "only the P0 clip is left");
                continue;
            }
            require(ev_core->requeue_expired(ev_later).value() == 1, "evicted clip is offered again");
            for (int attempt = 0; attempt < 2; ++attempt) {
                require(ev_core->drain_and_deliver_clips(1024 * 1024, refuse).value() == 0, "failed upload");
            }
            auto ev_rest = ev_core->drain_encrypted_clips(1024 * 1024).value();
            require(ev_rest.size() == 2 && ev_rest[0].priority == 0, "P0 clip and evicted P2 clip are delivered");
            require(ev_rest[1].clip_id == ev_p2[0].clip_id && ev_rest[1].tdfr_bytes == ev_p2[0].tdfr_bytes,
                    "the evicted clip keeps its bytes through failed uploads");
            for (const auto& clip : ev_rest) {
                require(ev_core->ack_clip(clip.clip_id).value(), "ACK confirms the redelivered clip");
            }
            require(ev_core->drain_encrypted_clips(1024 * 1024).value().empty(), "nothing is left after the ACKs");
        }
    }

    std::filesystem::remove_all(tmp_dir);
    std::cout << "ALL_ROS2_RECORDER_E2E_PASSED\n";
    return 0;
}
#endif
