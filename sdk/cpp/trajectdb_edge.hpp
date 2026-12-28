// TrajectDB Edge C++20 Header-Only RAII SDK (v1.10.0)
//
// Zero-dependency single-header C++20 wrapper over `sdk/c/trajectdb_edge.h`.
// Works identically on macOS, Linux, Raspberry Pi, NVIDIA Jetson, QNX/embedded Linux,
// and ROS 2 Humble/Jazzy nodes linked against `libtrajectdb.so` or `libtrajectdb.a`.
//
// Features (100% TrajectDB Edge v1.10.0 parity):
// - Move-only RAII `trajectdb::EdgeDb` with `std::unique_ptr`-backed handle ownership (zero leaks)
// - `std::span<const std::byte>` binary views, `std::string_view` inputs, `Result<T>` / `EdgeError`
// - XChaCha20-Poly1305 encrypted `.tedge` (`TEDE` v1) snapshots & `.tedge.wal` (`TEWE` v1) WAL
// - Merkle-DAG prefix dedup, FastCDC blobs, XOR frames, robotics sensor rings, bi-temporal memory, SQL
// - On-device FWHT 4-bit RaBitQ vector search & RRF hybrid search
// - Content-defined BLAKE3 Prolly-Tree O(d log N) set reconciliation
// - Context-Compaction DAG Ledger rehydration & dropped-entity forensics
// - Encrypted Shadow-Mode Flight-Data Recorder with OTA trigger policies & priority `TDFR` v1 clips

#pragma once

#if __cplusplus < 202002L
#error "trajectdb_edge.hpp requires C++20 (-std=c++20)"
#endif

#include "trajectdb_edge.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <locale>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <variant>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace trajectdb {

// ── Error & Result<T> (`std::expected`-like C++20 Result Type) ───────────────────────────────────

enum class ErrorCode {
    Ok = 0,
    OpenFailed,
    InvalidArgument,
    ClosedHandle,
    EncryptionFailed,
    ExecutionFailed,
    CompactionFailed,
    FlightRecorderFailed,
    IoFailed,
};

struct EdgeError {
    ErrorCode code = ErrorCode::ExecutionFailed;
    std::string message;
};

class EdgeException : public std::runtime_error {
public:
    explicit EdgeException(const EdgeError& err)
        : std::runtime_error(err.message), code_(err.code) {}
    ErrorCode code() const noexcept { return code_; }

private:
    ErrorCode code_;
};

template <typename T>
class Result {
public:
    Result(T val) : storage_(std::move(val)) {}
    Result(EdgeError err) : storage_(std::move(err)) {}

    [[nodiscard]] bool has_value() const noexcept { return std::holds_alternative<T>(storage_); }
    [[nodiscard]] explicit operator bool() const noexcept { return has_value(); }

    [[nodiscard]] T& value() & {
        if (!has_value()) throw EdgeException(error());
        return std::get<T>(storage_);
    }
    [[nodiscard]] const T& value() const& {
        if (!has_value()) throw EdgeException(error());
        return std::get<T>(storage_);
    }
    [[nodiscard]] T&& value() && {
        if (!has_value()) throw EdgeException(error());
        return std::get<T>(std::move(storage_));
    }

    [[nodiscard]] T value_or(T fallback) const& {
        return has_value() ? std::get<T>(storage_) : std::move(fallback);
    }

    [[nodiscard]] const EdgeError& error() const& { return std::get<EdgeError>(storage_); }

private:
    std::variant<T, EdgeError> storage_;
};

template <>
class Result<void> {
public:
    Result() = default;
    Result(EdgeError err) : err_(std::move(err)) {}

    [[nodiscard]] bool has_value() const noexcept { return !err_.has_value(); }
    [[nodiscard]] explicit operator bool() const noexcept { return has_value(); }

    void value() const {
        if (err_.has_value()) throw EdgeException(*err_);
    }

    [[nodiscard]] const EdgeError& error() const& { return *err_; }

private:
    std::optional<EdgeError> err_;
};

// ── Typed Value Structs ──────────────────────────────────────────────────────────────────────────

struct Message {
    std::string role;
    std::string content;
};

struct FlightClip {
    std::string clip_id;
    uint8_t priority = 255;
    std::string primary_rule_id;
    bool encrypted = false;
    int64_t window_start_ms = 0;
    int64_t window_end_ms = 0;
    size_t frame_count = 0;
    size_t sealed_bytes_len = 0;
    std::vector<std::byte> tdfr_bytes;
};

// ── Internal Zero-Dependency Codec & JSON Utilities ──────────────────────────────────────────────

namespace detail {

inline void volatile_zeroize(void* ptr, size_t len) noexcept {
    volatile unsigned char* p = static_cast<volatile unsigned char*>(ptr);
    for (size_t i = 0; i < len; ++i) {
        p[i] = 0;
    }
}

inline std::string last_error_or(std::string_view fallback) {
    const char* err = traject_edge_last_error();
    if (err != nullptr && err[0] != '\0') {
        return std::string(err);
    }
    return std::string(fallback);
}

inline std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    static constexpr char kHex[] = "0123456789abcdef";
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0x0F]);
                    out.push_back(kHex[c & 0x0F]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

inline EdgeError non_finite(std::string_view name) {
    return {ErrorCode::InvalidArgument, std::string(name) + " must be finite (NaN/Infinity rejected)"};
}

inline bool all_finite(std::span<const float> values) {
    return std::all_of(values.begin(), values.end(), [](float v) { return std::isfinite(v); });
}

inline std::string format_number(double v) {
    // Callers preflight their complete input and return Result errors before serializing.
    if (!std::isfinite(v)) throw EdgeException(non_finite("number"));
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss.precision(15);
    oss << v;
    return oss.str();
}

inline std::string hex_encode(std::span<const std::byte> data) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (std::byte b : data) {
        auto v = std::to_integer<unsigned int>(b);
        out.push_back(kHex[(v >> 4) & 0x0F]);
        out.push_back(kHex[v & 0x0F]);
    }
    return out;
}

inline std::string base64_encode(std::span<const std::byte> data) {
    static constexpr char kB64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= data.size()) {
        uint32_t v = (static_cast<uint32_t>(std::to_integer<uint8_t>(data[i])) << 16) |
                     (static_cast<uint32_t>(std::to_integer<uint8_t>(data[i + 1])) << 8) |
                     static_cast<uint32_t>(std::to_integer<uint8_t>(data[i + 2]));
        out.push_back(kB64[(v >> 18) & 0x3F]);
        out.push_back(kB64[(v >> 12) & 0x3F]);
        out.push_back(kB64[(v >> 6) & 0x3F]);
        out.push_back(kB64[v & 0x3F]);
        i += 3;
    }
    const size_t rem = data.size() - i;
    if (rem == 1) {
        uint32_t v = static_cast<uint32_t>(std::to_integer<uint8_t>(data[i])) << 16;
        out.push_back(kB64[(v >> 18) & 0x3F]);
        out.push_back(kB64[(v >> 12) & 0x3F]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2) {
        uint32_t v = (static_cast<uint32_t>(std::to_integer<uint8_t>(data[i])) << 16) |
                     (static_cast<uint32_t>(std::to_integer<uint8_t>(data[i + 1])) << 8);
        out.push_back(kB64[(v >> 18) & 0x3F]);
        out.push_back(kB64[(v >> 12) & 0x3F]);
        out.push_back(kB64[(v >> 6) & 0x3F]);
        out.push_back('=');
    }
    return out;
}

inline Result<std::vector<std::byte>> base64_decode(std::string_view b64) {
    auto decode_char = [](unsigned char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::vector<std::byte> out;
    out.reserve((b64.size() / 4) * 3);
    uint32_t acc = 0;
    int bits = 0;
    for (unsigned char c : b64) {
        if (c == '=' || c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
        int v = decode_char(c);
        if (v < 0) {
            return EdgeError{ErrorCode::ExecutionFailed, "invalid base64 character"};
        }
        acc = (acc << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<std::byte>((acc >> bits) & 0xFF));
        }
    }
    return out;
}

inline size_t skip_json_ws(std::string_view s, size_t pos) noexcept {
    while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\n' || s[pos] == '\r')) {
        ++pos;
    }
    return pos;
}

inline int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

inline bool parse_hex4(std::string_view s, size_t pos, uint32_t& out) noexcept {
    if (pos + 4 > s.size()) return false;
    uint32_t val = 0;
    for (size_t k = 0; k < 4; ++k) {
        int d = hex_nibble(s[pos + k]);
        if (d < 0) return false;
        val = (val << 4) | static_cast<uint32_t>(d);
    }
    out = val;
    return true;
}

inline void append_utf8_codepoint(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0x10FFFF) {
        out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

/// Parse and unescape a JSON string literal starting at `quote_pos` (`s[quote_pos] == '"'`),
/// supporting full `\uXXXX` escapes and UTF-16 surrogate pairs. Advances `next_pos` past closing `"`.
inline std::optional<std::string> parse_json_string_at(
    std::string_view s,
    size_t quote_pos,
    size_t& next_pos
) {
    if (quote_pos >= s.size() || s[quote_pos] != '"') return std::nullopt;
    std::string out;
    size_t i = quote_pos + 1;
    while (i < s.size()) {
        char c = s[i];
        if (c == '\\') {
            if (i + 1 >= s.size()) return std::nullopt;
            char next = s[i + 1];
            switch (next) {
                case '"':  out.push_back('"');  i += 2; break;
                case '\\': out.push_back('\\'); i += 2; break;
                case '/':  out.push_back('/');  i += 2; break;
                case 'b':  out.push_back('\b'); i += 2; break;
                case 'f':  out.push_back('\f'); i += 2; break;
                case 'n':  out.push_back('\n'); i += 2; break;
                case 'r':  out.push_back('\r'); i += 2; break;
                case 't':  out.push_back('\t'); i += 2; break;
                case 'u': {
                    uint32_t u1 = 0;
                    if (!parse_hex4(s, i + 2, u1)) return std::nullopt;
                    i += 6;
                    if (u1 >= 0xD800 && u1 <= 0xDBFF) {
                        if (i + 6 <= s.size() && s[i] == '\\' && s[i + 1] == 'u') {
                            uint32_t u2 = 0;
                            if (parse_hex4(s, i + 2, u2) && u2 >= 0xDC00 && u2 <= 0xDFFF) {
                                uint32_t cp = 0x10000 + (((u1 - 0xD800) << 10) | (u2 - 0xDC00));
                                append_utf8_codepoint(out, cp);
                                i += 6;
                                break;
                            }
                        }
                        return std::nullopt;
                    }
                    if (u1 >= 0xDC00 && u1 <= 0xDFFF) {
                        return std::nullopt;
                    }
                    append_utf8_codepoint(out, u1);
                    break;
                }
                default:
                    out.push_back(next);
                    i += 2;
                    break;
            }
        } else if (c == '"') {
            next_pos = i + 1;
            return out;
        } else {
            out.push_back(c);
            ++i;
        }
    }
    return std::nullopt;
}

/// Skip one complete JSON value starting at `pos` and return its exclusive end offset.
inline size_t skip_json_value(std::string_view s, size_t pos) noexcept {
    size_t i = skip_json_ws(s, pos);
    if (i >= s.size()) return s.size();
    char c = s[i];
    if (c == '"') {
        ++i;
        bool escaped = false;
        while (i < s.size()) {
            if (escaped) {
                escaped = false;
            } else if (s[i] == '\\') {
                escaped = true;
            } else if (s[i] == '"') {
                return i + 1;
            }
            ++i;
        }
        return s.size();
    }
    if (c == '{' || c == '[') {
        int depth = 0;
        bool in_str = false;
        bool escaped = false;
        while (i < s.size()) {
            char ch = s[i];
            if (in_str) {
                if (escaped) escaped = false;
                else if (ch == '\\') escaped = true;
                else if (ch == '"') in_str = false;
            } else {
                if (ch == '"') in_str = true;
                else if (ch == '{' || ch == '[') ++depth;
                else if (ch == '}' || ch == ']') {
                    --depth;
                    if (depth == 0) return i + 1;
                }
            }
            ++i;
        }
        return s.size();
    }
    while (i < s.size() && s[i] != ',' && s[i] != '}' && s[i] != ']' &&
           s[i] != ' ' && s[i] != '\t' && s[i] != '\n' && s[i] != '\r') {
        ++i;
    }
    return i;
}

/// Structurally locate the value slice of top-level key `target_key` inside a JSON object.
inline std::optional<std::string_view> find_json_field_value(
    std::string_view json,
    std::string_view target_key
) {
    size_t i = skip_json_ws(json, 0);
    if (i >= json.size() || json[i] != '{') return std::nullopt;
    i = skip_json_ws(json, i + 1);
    while (i < json.size() && json[i] != '}') {
        size_t after_key = 0;
        auto key_opt = parse_json_string_at(json, i, after_key);
        if (!key_opt.has_value()) return std::nullopt;
        i = skip_json_ws(json, after_key);
        if (i >= json.size() || json[i] != ':') return std::nullopt;
        size_t val_start = skip_json_ws(json, i + 1);
        size_t val_end = skip_json_value(json, val_start);
        if (*key_opt == target_key) {
            return json.substr(val_start, val_end - val_start);
        }
        i = skip_json_ws(json, val_end);
        if (i < json.size() && json[i] == ',') {
            i = skip_json_ws(json, i + 1);
        } else {
            break;
        }
    }
    return std::nullopt;
}

inline std::optional<std::string> extract_json_string(std::string_view json, std::string_view key) {
    auto val = find_json_field_value(json, key);
    if (!val.has_value() || val->empty() || (*val)[0] != '"') return std::nullopt;
    size_t next = 0;
    return parse_json_string_at(*val, 0, next);
}

inline std::optional<int64_t> extract_json_i64(std::string_view json, std::string_view key) {
    auto val = find_json_field_value(json, key);
    if (!val.has_value() || val->empty()) return std::nullopt;
    int64_t out = 0;
    auto [ptr, ec] = std::from_chars(val->data(), val->data() + val->size(), out);
    if (ec != std::errc{} || ptr != val->data() + val->size()) return std::nullopt;
    return out;
}

inline std::optional<bool> extract_json_bool(std::string_view json, std::string_view key) {
    auto val = find_json_field_value(json, key);
    if (!val.has_value()) return std::nullopt;
    if (*val == "true") return true;
    if (*val == "false") return false;
    return std::nullopt;
}

/// Structurally locate the first JSON array slice under key `target_key`, preferring top-level
/// keys and recursively descending only into structural JSON objects/arrays (never matching text
/// inside string literals). Bounded to `max_depth` levels to prevent stack overflow.
inline std::optional<std::string_view> find_json_array_value_structural(
    std::string_view json,
    std::string_view target_key,
    int depth = 0
) {
    if (depth > 32) return std::nullopt;
    size_t i = skip_json_ws(json, 0);
    if (i >= json.size()) return std::nullopt;
    if (json[i] == '{') {
        // First pass: check direct top-level keys of this object.
        if (auto direct = find_json_field_value(json.substr(i), target_key);
            direct.has_value() && !direct->empty() && (*direct)[0] == '[') {
            return direct;
        }
        // Second pass: structurally descend into nested object/array values (strings are skipped).
        i = skip_json_ws(json, i + 1);
        while (i < json.size() && json[i] != '}') {
            size_t after_key = 0;
            auto key_opt = parse_json_string_at(json, i, after_key);
            if (!key_opt.has_value()) return std::nullopt;
            i = skip_json_ws(json, after_key);
            if (i >= json.size() || json[i] != ':') return std::nullopt;
            size_t val_start = skip_json_ws(json, i + 1);
            size_t val_end = skip_json_value(json, val_start);
            if (val_start < val_end && (json[val_start] == '{' || json[val_start] == '[')) {
                if (auto nested = find_json_array_value_structural(
                        json.substr(val_start, val_end - val_start), target_key, depth + 1);
                    nested.has_value()) {
                    return nested;
                }
            }
            i = skip_json_ws(json, val_end);
            if (i < json.size() && json[i] == ',') {
                i = skip_json_ws(json, i + 1);
            } else {
                break;
            }
        }
        return std::nullopt;
    }
    if (json[i] == '[') {
        i = skip_json_ws(json, i + 1);
        while (i < json.size() && json[i] != ']') {
            size_t elem_end = skip_json_value(json, i);
            if (i < elem_end && (json[i] == '{' || json[i] == '[')) {
                if (auto nested = find_json_array_value_structural(
                        json.substr(i, elem_end - i), target_key, depth + 1);
                    nested.has_value()) {
                    return nested;
                }
            }
            i = skip_json_ws(json, elem_end);
            if (i < json.size() && json[i] == ',') {
                i = skip_json_ws(json, i + 1);
            } else {
                break;
            }
        }
    }
    return std::nullopt;
}

inline std::vector<std::string_view> split_json_array_objects(
    std::string_view json,
    std::string_view array_key
) {
    auto arr_opt = find_json_array_value_structural(json, array_key);
    if (!arr_opt.has_value() || arr_opt->size() < 2 || (*arr_opt)[0] != '[') return {};
    std::string_view arr = *arr_opt;
    std::vector<std::string_view> objs;
    size_t i = skip_json_ws(arr, 1);
    while (i < arr.size() && arr[i] != ']') {
        size_t elem_end = skip_json_value(arr, i);
        if (arr[i] == '{' && elem_end <= arr.size()) {
            objs.push_back(arr.substr(i, elem_end - i));
        }
        i = skip_json_ws(arr, elem_end);
        if (i < arr.size() && arr[i] == ',') {
            i = skip_json_ws(arr, i + 1);
        } else {
            break;
        }
    }
    return objs;
}

}  // namespace detail

// ── Move-Only RAII EdgeDb ────────────────────────────────────────────────────────────────────────

class EdgeDb {
public:
    struct HandleDeleter {
        void operator()(TrajectEdgeHandle* h) const noexcept {
            if (h != nullptr) {
                traject_edge_close(h);
            }
        }
    };

    EdgeDb(const EdgeDb&) = delete;
    EdgeDb& operator=(const EdgeDb&) = delete;
    EdgeDb(EdgeDb&&) noexcept = default;
    EdgeDb& operator=(EdgeDb&&) noexcept = default;
    ~EdgeDb() = default;

    [[nodiscard]] bool is_open() const noexcept { return handle_ != nullptr; }
    void close() noexcept { handle_.reset(); }
    [[nodiscard]] TrajectEdgeHandle* raw_handle() const noexcept { return handle_.get(); }

    // ── Static Factories & Runtime Helpers ───────────────────────────────────────────────────────

    [[nodiscard]] static std::string_view version() noexcept {
        const char* v = traject_edge_version();
        return v != nullptr ? std::string_view(v) : std::string_view("unknown");
    }

    [[nodiscard]] static Result<void> seed_entropy(std::span<const std::byte> entropy) {
        if (entropy.size() < 16) {
            return EdgeError{ErrorCode::InvalidArgument, "entropy must be at least 16 bytes"};
        }
        int32_t rc = traject_edge_seed_entropy(
            reinterpret_cast<const uint8_t*>(entropy.data()),
            entropy.size()
        );
        if (rc != 0) {
            return EdgeError{ErrorCode::EncryptionFailed, detail::last_error_or("seed_entropy failed")};
        }
        return {};
    }

    [[nodiscard]] static Result<EdgeDb> open() {
        TrajectEdgeHandle* h = traject_edge_open();
        if (h == nullptr) {
            return EdgeError{ErrorCode::OpenFailed, detail::last_error_or("traject_edge_open failed")};
        }
        return EdgeDb(h);
    }

    [[nodiscard]] static Result<EdgeDb> open_snapshot(std::span<const std::byte> bytes) {
        if (bytes.empty()) {
            return EdgeError{ErrorCode::InvalidArgument, "snapshot bytes must not be empty"};
        }
        TrajectEdgeHandle* h = traject_edge_open_bytes(
            reinterpret_cast<const uint8_t*>(bytes.data()),
            bytes.size()
        );
        if (h == nullptr) {
            return EdgeError{ErrorCode::OpenFailed, detail::last_error_or("traject_edge_open_bytes failed")};
        }
        return EdgeDb(h);
    }

    [[nodiscard]] static Result<EdgeDb> open_snapshot_encrypted(
        std::span<const std::byte> bytes,
        std::span<const std::byte, 32> key
    ) {
        if (bytes.empty()) {
            return EdgeError{ErrorCode::InvalidArgument, "snapshot bytes must not be empty"};
        }
        TrajectEdgeHandle* h = traject_edge_from_snapshot_with_key_bytes(
            reinterpret_cast<const uint8_t*>(bytes.data()),
            bytes.size(),
            reinterpret_cast<const uint8_t*>(key.data()),
            key.size()
        );
        if (h == nullptr) {
            return EdgeError{ErrorCode::EncryptionFailed, detail::last_error_or("encrypted snapshot open failed")};
        }
        return EdgeDb(h);
    }

    [[nodiscard]] static Result<EdgeDb> open_snapshot_encrypted_hex(
        std::span<const std::byte> bytes,
        std::string_view key_hex
    ) {
        if (bytes.empty()) {
            return EdgeError{ErrorCode::InvalidArgument, "snapshot bytes must not be empty"};
        }
        if (key_hex.size() != 64) {
            return EdgeError{
                ErrorCode::InvalidArgument,
                "key_hex must be exactly 64 hex characters (empty/short key rejected to prevent plaintext downgrade)"
            };
        }
        TrajectEdgeHandle* h = traject_edge_from_snapshot_with_key_hex(
            reinterpret_cast<const uint8_t*>(bytes.data()),
            bytes.size(),
            key_hex.data(),
            key_hex.size()
        );
        if (h == nullptr) {
            return EdgeError{ErrorCode::EncryptionFailed, detail::last_error_or("encrypted snapshot open failed")};
        }
        return EdgeDb(h);
    }

    [[nodiscard]] static Result<EdgeDb> open_snapshot_with_passphrase(
        std::span<const std::byte> bytes,
        std::string_view passphrase
    ) {
        if (bytes.empty()) {
            return EdgeError{ErrorCode::InvalidArgument, "snapshot bytes must not be empty"};
        }
        if (passphrase.empty()) {
            return EdgeError{ErrorCode::InvalidArgument, "passphrase must not be empty"};
        }
        TrajectEdgeHandle* h = traject_edge_from_snapshot_with_passphrase(
            reinterpret_cast<const uint8_t*>(bytes.data()),
            bytes.size(),
            passphrase.data(),
            passphrase.size()
        );
        if (h == nullptr) {
            return EdgeError{
                ErrorCode::EncryptionFailed,
                detail::last_error_or("passphrase snapshot open failed")
            };
        }
        return EdgeDb(h);
    }

    /// Default maximum `.tedge` snapshot size read into memory by `open_persistent_passphrase`.
    static constexpr size_t kDefaultMaxSnapshotBytes = 512ULL * 1024ULL * 1024ULL;

    [[nodiscard]] static Result<EdgeDb> open_persistent_passphrase(
        std::string_view path,
        std::string_view passphrase,
        bool wal_sync = false,
        size_t checkpoint_threshold_bytes = 0,
        size_t max_snapshot_bytes = kDefaultMaxSnapshotBytes
    ) {
        if (path.empty()) {
            return EdgeError{ErrorCode::InvalidArgument, "persistent path must not be empty"};
        }
        if (passphrase.empty()) {
            return EdgeError{ErrorCode::InvalidArgument, "passphrase must not be empty"};
        }
        if (max_snapshot_bytes == 0) {
            return EdgeError{ErrorCode::InvalidArgument, "max_snapshot_bytes must be > 0"};
        }
        const std::string path_str(path);
        const std::string wal_path_str = path_str + ".wal";
        std::string open_req = std::string("{\"op\":\"open_persistent\",\"path\":") +
                               detail::json_escape(path) +
                               ",\"sync\":" + (wal_sync ? "true" : "false");
        if (checkpoint_threshold_bytes > 0) {
            open_req += ",\"checkpoint_threshold_bytes\":" + std::to_string(checkpoint_threshold_bytes);
        }
        open_req += "}";

        auto open_existing_snapshot = [&]() -> Result<EdgeDb> {
            std::error_code st_ec;
            const auto st = std::filesystem::status(path_str, st_ec);
            if (st_ec) {
                return EdgeError{
                    ErrorCode::IoFailed,
                    "failed to inspect snapshot file: " + st_ec.message()
                };
            }
            if (!std::filesystem::is_regular_file(st)) {
                return EdgeError{ErrorCode::OpenFailed, "snapshot path is not a regular file"};
            }
            std::error_code sz_ec;
            const uintmax_t raw_sz = std::filesystem::file_size(path_str, sz_ec);
            if (sz_ec) {
                return EdgeError{
                    ErrorCode::IoFailed,
                    "failed to stat snapshot file size: " + sz_ec.message()
                };
            }
            if (raw_sz == 0) {
                return EdgeError{ErrorCode::OpenFailed, "snapshot file is empty"};
            }
            if (raw_sz > static_cast<uintmax_t>(max_snapshot_bytes) ||
                raw_sz > static_cast<uintmax_t>(std::numeric_limits<size_t>::max())) {
                return EdgeError{
                    ErrorCode::IoFailed,
                    "snapshot file size (" + std::to_string(raw_sz) +
                        " bytes) exceeds max_snapshot_bytes (" + std::to_string(max_snapshot_bytes) + ")"
                };
            }
            std::ifstream in(path_str, std::ios::binary);
            if (!in) {
                return EdgeError{ErrorCode::IoFailed, "failed to open snapshot file for passphrase unlock"};
            }
            std::vector<std::byte> buf;
            buf.reserve(static_cast<size_t>(raw_sz));
            std::array<char, 65536> chunk{};
            while (in) {
                in.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
                const std::streamsize got = in.gcount();
                if (got > 0) {
                    const size_t n = static_cast<size_t>(got);
                    if (buf.size() + n > max_snapshot_bytes) {
                        return EdgeError{
                            ErrorCode::IoFailed,
                            "snapshot file grew past max_snapshot_bytes (" +
                                std::to_string(max_snapshot_bytes) + ") while reading"
                        };
                    }
                    const size_t prev_sz = buf.size();
                    buf.resize(prev_sz + n);
                    std::memcpy(buf.data() + prev_sz, chunk.data(), n);
                }
            }
            if (in.bad() || (!in.eof() && in.fail())) {
                return EdgeError{ErrorCode::IoFailed, "failed while reading snapshot file"};
            }
            if (buf.empty()) {
                return EdgeError{ErrorCode::OpenFailed, "snapshot file is empty"};
            }
            auto db_res = open_snapshot_with_passphrase(buf, passphrase);
            if (!db_res) return db_res;
            auto persist_res = db_res.value().exec_json(open_req);
            if (!persist_res) return persist_res.error();
            return db_res;
        };

        auto ensure_no_orphan_wal = [&]() -> Result<void> {
            std::error_code wal_ec;
            const auto wal_st = std::filesystem::status(wal_path_str, wal_ec);
            if (wal_ec) {
                if (wal_ec == std::errc::no_such_file_or_directory) {
                    return {};
                }
                return EdgeError{
                    ErrorCode::IoFailed,
                    "failed to inspect sibling WAL path: " + wal_ec.message()
                };
            }
            if (std::filesystem::exists(wal_st)) {
                // An interrupted first open can leave an empty WAL behind. The engine's lock file,
                // which is never removed, tells it apart from a checkpointed database whose
                // snapshot is missing.
                std::error_code size_ec;
                std::error_code lock_ec;
                if (std::filesystem::is_regular_file(wal_st) &&
                    std::filesystem::file_size(wal_path_str, size_ec) == 0 && !size_ec &&
                    !std::filesystem::exists(path_str + ".lock", lock_ec) && !lock_ec) {
                    return {};
                }
                return EdgeError{
                    ErrorCode::OpenFailed,
                    "orphan WAL file exists without snapshot file; refusing to create a new database over it"
                };
            }
            return {};
        };

        // Creates the empty sibling WAL right before the snapshot is published. Exclusive creation
        // finds an existing WAL and takes the name in one step, so no one else can create a WAL
        // between a check and the publish. Never removed on failure: another opener may already be
        // using it.
        auto reserve_wal = [&]() -> Result<void> {
#ifdef _WIN32
            HANDLE wal_h = CreateFileA(
                wal_path_str.c_str(),
                GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                nullptr
            );
            if (wal_h != INVALID_HANDLE_VALUE) {
                CloseHandle(wal_h);
                return {};
            }
            const DWORD wal_err = GetLastError();
            const bool wal_exists = wal_err == ERROR_FILE_EXISTS || wal_err == ERROR_ALREADY_EXISTS;
#else
            // Same mode as a WAL created by the engine.
            const int wal_fd = ::open(wal_path_str.c_str(), O_CREAT | O_EXCL | O_WRONLY, 0666);
            if (wal_fd >= 0) {
                (void)::close(wal_fd);
                return {};
            }
            const bool wal_exists = errno == EEXIST;
#endif
            if (!wal_exists) {
                return EdgeError{ErrorCode::IoFailed, "failed to create sibling WAL file"};
            }
            return ensure_no_orphan_wal();
        };

        // Whether anything has the snapshot's name by now: a database another opener created since
        // the first probe, or a symbolic link whose target is missing. The WAL of a linked database
        // belongs beside the target, so none may be created beside the link.
        auto name_is_taken = [&]() -> bool {
            std::error_code ec;
            return std::filesystem::exists(std::filesystem::symlink_status(path_str, ec));
        };

        std::error_code probe_ec;
        const auto probe_st = std::filesystem::status(path_str, probe_ec);
        if (!probe_ec) {
            if (std::filesystem::exists(probe_st)) {
                return open_existing_snapshot();
            }
        } else if (probe_ec != std::errc::no_such_file_or_directory) {
            return EdgeError{
                ErrorCode::IoFailed,
                "failed to inspect persistent snapshot path: " + probe_ec.message()
            };
        }

        if (name_is_taken()) return open_existing_snapshot();
        if (auto wal_chk = ensure_no_orphan_wal(); !wal_chk) {
            if (name_is_taken()) return open_existing_snapshot();
            return wal_chk.error();
        }

        auto db_res = open();
        if (!db_res) return db_res;
        auto lvl_res = db_res.value().set_format_level(2);
        if (!lvl_res) return lvl_res.error();
        auto pass_res = db_res.value().set_encryption_passphrase_generated_salt(passphrase);
        if (!pass_res) return pass_res.error();
        auto snap_res = db_res.value().save_snapshot();
        if (!snap_res) return snap_res.error();
        const auto& snap_bytes = snap_res.value();

        // Atomically publish the initial snapshot without clobbering any concurrent creator.
        bool raced_existing = false;
#ifdef _WIN32
        if (name_is_taken()) {
            db_res.value().close();
            return open_existing_snapshot();
        }
        if (auto wal_res = reserve_wal(); !wal_res) {
            if (name_is_taken()) {
                db_res.value().close();
                return open_existing_snapshot();
            }
            return wal_res.error();
        }
        HANDLE h = CreateFileA(
            path_str.c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            nullptr
        );
        if (h == INVALID_HANDLE_VALUE) {
            const DWORD err = GetLastError();
            if (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS) {
                raced_existing = true;
            } else {
                return EdgeError{ErrorCode::IoFailed, "failed to create initial snapshot file"};
            }
        } else {
            size_t off = 0;
            while (off < snap_bytes.size()) {
                const DWORD chunk_n = static_cast<DWORD>(
                    std::min<size_t>(snap_bytes.size() - off, 16ULL * 1024ULL * 1024ULL)
                );
                DWORD written = 0;
                if (!WriteFile(h, snap_bytes.data() + off, chunk_n, &written, nullptr) || written == 0) {
                    CloseHandle(h);
                    DeleteFileA(path_str.c_str());
                    return EdgeError{ErrorCode::IoFailed, "failed to write initial snapshot file"};
                }
                off += static_cast<size_t>(written);
            }
            if (!FlushFileBuffers(h)) {
                CloseHandle(h);
                DeleteFileA(path_str.c_str());
                return EdgeError{ErrorCode::IoFailed, "failed to flush initial snapshot file"};
            }
            CloseHandle(h);
        }
#else
        auto write_all_and_sync = [](int fd, const std::vector<std::byte>& data) -> bool {
            size_t off = 0;
            while (off < data.size()) {
                const ssize_t w = ::write(fd, data.data() + off, data.size() - off);
                if (w < 0) {
                    if (errno == EINTR) continue;
                    return false;
                }
                if (w == 0) return false;
                off += static_cast<size_t>(w);
            }
            return ::fsync(fd) == 0;
        };

        std::string tmp_path;
        int tmp_fd = -1;
        const auto pid = static_cast<unsigned long long>(::getpid());
        for (unsigned attempt = 0; attempt < 32; ++attempt) {
            const auto tick = static_cast<unsigned long long>(
                std::chrono::steady_clock::now().time_since_epoch().count()
            );
            tmp_path = path_str + ".init." + std::to_string(pid) + "." +
                       std::to_string(tick) + "." + std::to_string(attempt);
            tmp_fd = ::open(tmp_path.c_str(), O_CREAT | O_EXCL | O_WRONLY, 0600);
            if (tmp_fd >= 0) break;
            if (errno != EEXIST) {
                return EdgeError{
                    ErrorCode::IoFailed,
                    "failed to create staged snapshot file: " + std::string(std::strerror(errno))
                };
            }
        }
        if (tmp_fd < 0) {
            return EdgeError{ErrorCode::IoFailed, "failed to allocate unique staged snapshot file"};
        }
        const bool wrote_tmp = write_all_and_sync(tmp_fd, snap_bytes);
        const int write_errno = errno;
        const bool closed_tmp = (::close(tmp_fd) == 0);
        if (!wrote_tmp || !closed_tmp) {
            (void)::unlink(tmp_path.c_str());
            return EdgeError{
                ErrorCode::IoFailed,
                "failed to write/sync staged snapshot file: " + std::string(std::strerror(write_errno))
            };
        }
        if (name_is_taken()) {
            (void)::unlink(tmp_path.c_str());
            db_res.value().close();
            return open_existing_snapshot();
        }
        if (auto wal_res = reserve_wal(); !wal_res) {
            (void)::unlink(tmp_path.c_str());
            if (name_is_taken()) {
                db_res.value().close();
                return open_existing_snapshot();
            }
            return wal_res.error();
        }
        if (::link(tmp_path.c_str(), path_str.c_str()) != 0) {
            const int link_errno = errno;
            (void)::unlink(tmp_path.c_str());
            if (link_errno == EEXIST) {
                raced_existing = true;
            } else if (link_errno == ENOTSUP || link_errno == EOPNOTSUPP ||
                       link_errno == EPERM || link_errno == EXDEV) {
                // Fallback for filesystems without hard links: exclusive direct creation.
                const int excl_fd = ::open(path_str.c_str(), O_CREAT | O_EXCL | O_WRONLY, 0600);
                if (excl_fd < 0) {
                    if (errno == EEXIST) {
                        raced_existing = true;
                    } else {
                        return EdgeError{
                            ErrorCode::IoFailed,
                            "failed to create initial snapshot file: " + std::string(std::strerror(errno))
                        };
                    }
                } else {
                    const bool ok_w = write_all_and_sync(excl_fd, snap_bytes);
                    const int w_err = errno;
                    const bool ok_c = (::close(excl_fd) == 0);
                    if (!ok_w || !ok_c) {
                        (void)::unlink(path_str.c_str());
                        return EdgeError{
                            ErrorCode::IoFailed,
                            "failed to write/sync initial snapshot file: " + std::string(std::strerror(w_err))
                        };
                    }
                }
            } else {
                return EdgeError{
                    ErrorCode::IoFailed,
                    "failed to publish initial snapshot atomically: " + std::string(std::strerror(link_errno))
                };
            }
        } else {
            (void)::unlink(tmp_path.c_str());
            // Best-effort parent directory fsync for crash durability.
            const auto parent = std::filesystem::path(path_str).parent_path();
            const std::string parent_str = parent.empty() ? "." : parent.string();
            const int dir_fd = ::open(parent_str.c_str(), O_RDONLY);
            if (dir_fd >= 0) {
                (void)::fsync(dir_fd);
                (void)::close(dir_fd);
            }
        }
#endif

        if (raced_existing) {
            db_res.value().close();
            return open_existing_snapshot();
        }

        auto persist_res = db_res.value().exec_json(open_req);
        if (!persist_res) return persist_res.error();
        return db_res;
    }

    [[nodiscard]] static Result<EdgeDb> open_persistent(
        std::string_view path,
        bool wal_sync = false,
        size_t checkpoint_threshold_bytes = 0
    ) {
        if (path.empty()) {
            return EdgeError{ErrorCode::InvalidArgument, "persistent path must not be empty"};
        }
        TrajectEdgeHandle* h = traject_edge_open_persistent(
            path.data(),
            path.size(),
            nullptr,
            0,
            wal_sync ? 1 : 0,
            checkpoint_threshold_bytes
        );
        if (h == nullptr) {
            return EdgeError{ErrorCode::OpenFailed, detail::last_error_or("open_persistent failed")};
        }
        return EdgeDb(h);
    }

    [[nodiscard]] static Result<EdgeDb> open_persistent_encrypted(
        std::string_view path,
        std::string_view key_hex,
        bool wal_sync = false,
        size_t checkpoint_threshold_bytes = 0
    ) {
        if (path.empty()) {
            return EdgeError{ErrorCode::InvalidArgument, "persistent path must not be empty"};
        }
        if (key_hex.size() != 64) {
            return EdgeError{ErrorCode::InvalidArgument, "key_hex must be exactly 64 hex characters"};
        }
        TrajectEdgeHandle* h = traject_edge_open_persistent(
            path.data(),
            path.size(),
            key_hex.data(),
            key_hex.size(),
            wal_sync ? 1 : 0,
            checkpoint_threshold_bytes
        );
        if (h == nullptr) {
            return EdgeError{ErrorCode::EncryptionFailed, detail::last_error_or("open_persistent_encrypted failed")};
        }
        return EdgeDb(h);
    }

    [[nodiscard]] static Result<EdgeDb> open_persistent_encrypted(
        std::string_view path,
        std::span<const std::byte, 32> key,
        bool wal_sync = false,
        size_t checkpoint_threshold_bytes = 0
    ) {
        std::string hex = detail::hex_encode(key);
        auto res = open_persistent_encrypted(path, hex, wal_sync, checkpoint_threshold_bytes);
        detail::volatile_zeroize(hex.data(), hex.size());
        return res;
    }

    // ── Encryption (XChaCha20-Poly1305 TEDE v1 / TEWE v1) ────────────────────────────────────────
    // IMPORTANT (persistent handles): On any error from set_encryption_*, the on-disk snapshot may
    // already be re-encrypted under the new key/passphrase (e.g. after a post-rename directory
    // sync failure). Retain both old and new key material until a retry or reopen succeeds, and
    // inspect is_encrypted() to check which state is active.

    [[nodiscard]] Result<void> set_encryption_key(std::span<const std::byte, 32> key) {
        if (!handle_) return closed_err();
        int32_t rc = traject_edge_set_encryption_key_bytes(
            handle_.get(),
            reinterpret_cast<const uint8_t*>(key.data()),
            key.size()
        );
        if (rc != 0) {
            return EdgeError{ErrorCode::EncryptionFailed, detail::last_error_or("set_encryption_key failed")};
        }
        return {};
    }

    [[nodiscard]] Result<void> set_encryption_key_hex(std::string_view key_hex) {
        if (!handle_) return closed_err();
        int32_t rc = traject_edge_set_encryption_key_hex(
            handle_.get(),
            key_hex.data(),
            key_hex.size()
        );
        if (rc != 0) {
            return EdgeError{ErrorCode::EncryptionFailed, detail::last_error_or("set_encryption_key_hex failed")};
        }
        return {};
    }

    [[nodiscard]] Result<void> set_encryption_passphrase(
        std::string_view passphrase,
        std::span<const std::byte> salt
    ) {
        if (!handle_) return closed_err();
        int32_t rc = traject_edge_set_encryption_passphrase(
            handle_.get(),
            passphrase.data(),
            passphrase.size(),
            reinterpret_cast<const uint8_t*>(salt.data()),
            salt.size()
        );
        if (rc != 0) {
            return EdgeError{ErrorCode::EncryptionFailed, detail::last_error_or("set_encryption_passphrase failed")};
        }
        return {};
    }

    [[nodiscard]] Result<bool> is_encrypted() const {
        if (!handle_) return closed_err();
        int32_t rc = traject_edge_is_encrypted(handle_.get());
        if (rc < 0) {
            return EdgeError{ErrorCode::ExecutionFailed, detail::last_error_or("is_encrypted failed")};
        }
        return rc == 1;
    }

    /// `.tedge` format level of files this handle writes: `1` (the default, the layout earlier
    /// releases read) or `2` (enables both KDF blocks on passphrase-sealed snapshots and paired
    /// `TEDW\x02` WAL headers + pairing metadata on plaintext databases; v1.12.0 and earlier
    /// releases refuse both encrypted and plaintext level-2 files).
    [[nodiscard]] Result<uint32_t> format_level() const {
        if (!handle_) return closed_err();
        int32_t level = traject_edge_format_level(handle_.get());
        if (level < 1) {
            return EdgeError{ErrorCode::ExecutionFailed, detail::last_error_or("format_level failed")};
        }
        return static_cast<uint32_t>(level);
    }

    /// Choose the `.tedge` format level (`1` or `2`) of the snapshots this handle writes. Lowering
    /// the level to `1` is refused while the active key came from a level-2 passphrase.
    [[nodiscard]] Result<void> set_format_level(uint32_t level) {
        if (!handle_) return closed_err();
        if (traject_edge_set_format_level(handle_.get(), level) != 0) {
            return EdgeError{ErrorCode::InvalidArgument, detail::last_error_or("set_format_level failed")};
        }
        return {};
    }

    /// At format level 2, derive a key with PBKDF2-HMAC-SHA256 (600,000 iterations) from the
    /// passphrase and a 16-byte salt from the platform CSPRNG, and activate it. The salt is written
    /// to the KDF block of every snapshot this key seals. Refused at format level 1.
    [[nodiscard]] Result<void> set_encryption_passphrase_generated_salt(std::string_view passphrase) {
        if (!handle_) return closed_err();
        int32_t rc = traject_edge_set_encryption_passphrase_generated_salt(
            handle_.get(),
            passphrase.data(),
            passphrase.size()
        );
        if (rc != 0) {
            return EdgeError{
                ErrorCode::EncryptionFailed,
                detail::last_error_or("set_encryption_passphrase_generated_salt failed")};
        }
        return {};
    }

    // ── Snapshots & Crash-Safe WAL ───────────────────────────────────────────────────────────────

    [[nodiscard]] Result<std::vector<std::byte>> save_snapshot() const {
        if (!handle_) return closed_err();
        size_t len = 0;
        uint8_t* raw = traject_edge_save_bytes(handle_.get(), &len);
        if (raw == nullptr) {
            return EdgeError{ErrorCode::ExecutionFailed, detail::last_error_or("save_snapshot failed")};
        }
        std::vector<std::byte> out(len);
        if (len > 0) {
            std::memcpy(out.data(), raw, len);
        }
        traject_edge_free_bytes(raw, len);
        return out;
    }

    [[nodiscard]] Result<std::string> save_file(std::string_view path) {
        return exec_json(std::string("{\"op\":\"save_file\",\"path\":") + detail::json_escape(path) + "}");
    }

    [[nodiscard]] Result<void> flush_wal() {
        if (!handle_) return closed_err();
        int32_t rc = traject_edge_flush_wal(handle_.get());
        if (rc != 0) {
            return EdgeError{ErrorCode::IoFailed, detail::last_error_or("flush_wal failed")};
        }
        return {};
    }

    [[nodiscard]] Result<std::string> enable_wal(
        bool enabled = true,
        std::optional<bool> sync = std::nullopt,
        std::optional<size_t> checkpoint_threshold_bytes = std::nullopt,
        std::optional<size_t> max_store_bytes = std::nullopt
    ) {
        std::string req = std::string("{\"op\":\"enable_wal\",\"enabled\":") + (enabled ? "true" : "false");
        if (sync.has_value()) {
            req += std::string(",\"sync\":") + (*sync ? "true" : "false");
        }
        if (checkpoint_threshold_bytes.has_value()) {
            req += ",\"checkpoint_threshold_bytes\":" + std::to_string(*checkpoint_threshold_bytes);
        }
        if (max_store_bytes.has_value()) {
            req += ",\"max_store_bytes\":" + std::to_string(*max_store_bytes);
        }
        req.push_back('}');
        return exec_json(req);
    }

    [[nodiscard]] Result<std::string> wal_stats() { return exec_json("{\"op\":\"wal_stats\"}"); }

    [[nodiscard]] Result<std::vector<std::byte>> export_wal_bytes() {
        auto res = exec_json("{\"op\":\"export_wal_bytes\"}");
        if (!res) return res.error();
        auto b64 = detail::extract_json_string(res.value(), "data_b64");
        if (!b64.has_value() || b64->empty()) return std::vector<std::byte>{};
        return detail::base64_decode(*b64);
    }

    [[nodiscard]] Result<std::string> apply_wal_bytes(std::span<const std::byte> wal_bytes) {
        std::string b64 = detail::base64_encode(wal_bytes);
        return exec_json("{\"op\":\"apply_wal_bytes\",\"data_b64\":" + detail::json_escape(b64) + "}");
    }

    [[nodiscard]] Result<std::string> checkpoint() { return exec_json("{\"op\":\"checkpoint\"}"); }

    // ── Unified JSON Dispatcher & Core Storage APIs ──────────────────────────────────────────────

    [[nodiscard]] Result<std::string> exec_json(std::string_view op_json) {
        if (!handle_) return closed_err();
        char* out = traject_edge_exec_json(handle_.get(), op_json.data(), op_json.size());
        if (out == nullptr) {
            return EdgeError{ErrorCode::ExecutionFailed, detail::last_error_or("exec_json failed")};
        }
        std::string result(out);
        traject_edge_free_str(out);
        return result;
    }

    [[nodiscard]] Result<std::string> ingest_span_json(std::string_view span_json) {
        if (!handle_) return closed_err();
        if (span_json.empty()) {
            return EdgeError{ErrorCode::InvalidArgument, "span_json must not be empty"};
        }
        uint8_t* out_ptr = nullptr;
        size_t out_len = 0;
        int32_t rc = traject_edge_ingest_span_json(
            handle_.get(), span_json.data(), span_json.size(), &out_ptr, &out_len
        );
        return take_out_json(rc, out_ptr, out_len, ErrorCode::ExecutionFailed, "ingest_span_json failed");
    }

    [[nodiscard]] Result<std::string> ingest_messages(
        std::string_view trace_id,
        std::span<const Message> messages,
        std::string_view model = "",
        std::string_view span_id = ""
    ) {
        std::string req = "{\"op\":\"ingest_messages\",\"trace_id\":" + detail::json_escape(trace_id);
        if (!model.empty()) req += ",\"model\":" + detail::json_escape(model);
        if (!span_id.empty()) req += ",\"span_id\":" + detail::json_escape(span_id);
        req += ",\"messages\":[";
        for (size_t i = 0; i < messages.size(); ++i) {
            if (i > 0) req.push_back(',');
            req += "{\"role\":" + detail::json_escape(messages[i].role) +
                   ",\"content\":" + detail::json_escape(messages[i].content) + "}";
        }
        req += "]}";
        return exec_json(req);
    }

    [[nodiscard]] Result<std::string> reconstruct_conversation(std::string_view head_hash) {
        return exec_json(
            "{\"op\":\"reconstruct_conversation\",\"head_hash\":" + detail::json_escape(head_hash) + "}"
        );
    }

    [[nodiscard]] Result<std::string> put_blob(std::span<const std::byte> data) {
        std::string b64 = detail::base64_encode(data);
        auto res = exec_json("{\"op\":\"put_blob\",\"data_b64\":" + detail::json_escape(b64) + "}");
        if (!res) return res.error();
        auto hash = detail::extract_json_string(res.value(), "hash");
        if (!hash.has_value()) {
            return EdgeError{ErrorCode::ExecutionFailed, "put_blob response missing hash"};
        }
        return *hash;
    }

    [[nodiscard]] Result<std::vector<std::byte>> get_blob(std::string_view hash) {
        auto res = exec_json("{\"op\":\"get_blob\",\"hash\":" + detail::json_escape(hash) + "}");
        if (!res) return res.error();
        auto b64 = detail::extract_json_string(res.value(), "data_b64");
        if (!b64.has_value()) {
            return EdgeError{ErrorCode::ExecutionFailed, "get_blob response missing data_b64"};
        }
        return detail::base64_decode(*b64);
    }

    [[nodiscard]] Result<std::string> put_frame(
        std::span<const std::byte> data,
        uint32_t width,
        uint32_t height,
        std::string_view prev_frame_hash = "",
        std::string_view format = "rgba8"
    ) {
        std::string req = "{\"op\":\"put_frame\",\"data_b64\":" +
                          detail::json_escape(detail::base64_encode(data)) +
                          ",\"width\":" + std::to_string(width) +
                          ",\"height\":" + std::to_string(height) +
                          ",\"format\":" + detail::json_escape(format);
        if (!prev_frame_hash.empty()) {
            req += ",\"prev_frame_hash\":" + detail::json_escape(prev_frame_hash);
        }
        req.push_back('}');
        auto res = exec_json(req);
        if (!res) return res.error();
        auto hash = detail::extract_json_string(res.value(), "hash");
        if (!hash.has_value()) {
            return EdgeError{ErrorCode::ExecutionFailed, "put_frame response missing hash"};
        }
        return *hash;
    }

    [[nodiscard]] Result<std::vector<std::byte>> get_frame(std::string_view hash) {
        auto res = exec_json("{\"op\":\"get_frame\",\"hash\":" + detail::json_escape(hash) + "}");
        if (!res) return res.error();
        auto b64 = detail::extract_json_string(res.value(), "data_b64");
        if (!b64.has_value()) {
            return EdgeError{ErrorCode::ExecutionFailed, "get_frame response missing data_b64"};
        }
        return detail::base64_decode(*b64);
    }

    [[nodiscard]] Result<std::string> ingest_sensor_frame(
        std::string_view episode_id,
        uint64_t timestamp_ms,
        std::string_view modality,
        std::span<const float> values
    ) {
        if (!detail::all_finite(values)) return detail::non_finite("values");
        std::string req = "{\"op\":\"ingest_sensor_frame\",\"episode_id\":" +
                          detail::json_escape(episode_id) +
                          ",\"timestamp_ms\":" + std::to_string(timestamp_ms) +
                          ",\"modality\":" + detail::json_escape(modality) +
                          ",\"values\":[";
        for (size_t i = 0; i < values.size(); ++i) {
            if (i > 0) req.push_back(',');
            req += detail::format_number(static_cast<double>(values[i]));
        }
        req += "]}";
        return exec_json(req);
    }

    [[nodiscard]] Result<std::string> get_sensor_frames(
        std::string_view episode_id = "",
        std::string_view modality = ""
    ) {
        std::string req = "{\"op\":\"get_sensor_frames\"";
        if (!episode_id.empty()) req += ",\"episode_id\":" + detail::json_escape(episode_id);
        if (!modality.empty()) req += ",\"modality\":" + detail::json_escape(modality);
        req.push_back('}');
        return exec_json(req);
    }

    [[nodiscard]] Result<std::string> remember(
        std::string_view id,
        std::string_view user_id,
        std::string_view content,
        uint64_t valid_from_ms = 0,
        float importance = 0.7f,
        std::span<const float> embedding = {}
    ) {
        if (!std::isfinite(importance)) return detail::non_finite("importance");
        if (!detail::all_finite(embedding)) return detail::non_finite("embedding");
        std::string req = "{\"op\":\"remember\",\"id\":" + detail::json_escape(id) +
                          ",\"user_id\":" + detail::json_escape(user_id) +
                          ",\"content\":" + detail::json_escape(content) +
                          ",\"valid_from_ms\":" + std::to_string(valid_from_ms) +
                          ",\"importance\":" + detail::format_number(static_cast<double>(importance));
        if (!embedding.empty()) {
            req += ",\"embedding\":[";
            for (size_t i = 0; i < embedding.size(); ++i) {
                if (i > 0) req.push_back(',');
                req += detail::format_number(static_cast<double>(embedding[i]));
            }
            req.push_back(']');
        }
        req.push_back('}');
        return exec_json(req);
    }

    [[nodiscard]] Result<std::string> recall_memory(
        std::string_view user_id,
        std::string_view query = "",
        size_t top_k = 5,
        std::optional<uint64_t> as_of_ms = std::nullopt
    ) {
        std::string req = "{\"op\":\"recall_memory\",\"user_id\":" + detail::json_escape(user_id) +
                          ",\"query\":" + detail::json_escape(query) +
                          ",\"top_k\":" + std::to_string(top_k);
        if (as_of_ms.has_value()) {
            req += ",\"as_of_ms\":" + std::to_string(*as_of_ms);
        }
        req.push_back('}');
        return exec_json(req);
    }

    [[nodiscard]] Result<std::string> invalidate_memory(std::string_view id, uint64_t invalid_at_ms) {
        return exec_json(
            "{\"op\":\"invalidate_memory\",\"id\":" + detail::json_escape(id) +
            ",\"invalid_at_ms\":" + std::to_string(invalid_at_ms) + "}"
        );
    }

    [[nodiscard]] Result<std::string> add_memory_edge(
        std::string_view from_id,
        std::string_view relation,
        std::string_view to_id
    ) {
        return exec_json(
            "{\"op\":\"add_memory_edge\",\"from_id\":" + detail::json_escape(from_id) +
            ",\"relation\":" + detail::json_escape(relation) +
            ",\"to_id\":" + detail::json_escape(to_id) + "}"
        );
    }

    [[nodiscard]] Result<std::string> query_sql(std::string_view sql) {
        return exec_json("{\"op\":\"query_sql\",\"sql\":" + detail::json_escape(sql) + "}");
    }

    [[nodiscard]] Result<std::string> kv_cache_stats() { return exec_json("{\"op\":\"kv_cache_stats\"}"); }
    [[nodiscard]] Result<std::string> dedup_stats() { return exec_json("{\"op\":\"dedup_stats\"}"); }
    [[nodiscard]] Result<std::string> stats() { return exec_json("{\"op\":\"stats\"}"); }

    [[nodiscard]] Result<std::string> match_trajectory(std::string_view pattern) {
        return exec_json("{\"op\":\"match_trajectory\",\"pattern\":" + detail::json_escape(pattern) + "}");
    }

    [[nodiscard]] Result<std::string> detect_agent_loops(size_t min_repeats = 3) {
        return exec_json("{\"op\":\"detect_agent_loops\",\"min_repeats\":" + std::to_string(min_repeats) + "}");
    }

    // ── On-Device FWHT 4-Bit RaBitQ Vector Search & Hybrid Search ────────────────────────────────

    [[nodiscard]] Result<std::string> upsert_vector(
        std::string_view id,
        std::span<const float> vector,
        std::string_view ns = "default",
        std::string_view text = ""
    ) {
        if (!detail::all_finite(vector)) return detail::non_finite("vector");
        std::string req = "{\"op\":\"upsert_vector\",\"id\":" + detail::json_escape(id) +
                          ",\"namespace\":" + detail::json_escape(ns) +
                          ",\"vector\":[";
        for (size_t i = 0; i < vector.size(); ++i) {
            if (i > 0) req.push_back(',');
            req += detail::format_number(static_cast<double>(vector[i]));
        }
        req.push_back(']');
        if (!text.empty()) req += ",\"text\":" + detail::json_escape(text);
        req.push_back('}');
        return exec_json(req);
    }

    [[nodiscard]] Result<std::string> search_vectors(
        std::span<const float> vector,
        size_t top_k = 10,
        std::string_view ns = "",
        std::string_view metric = "cosine"
    ) {
        return search_vectors_impl("search_vectors", vector, top_k, ns, metric);
    }

    [[nodiscard]] Result<std::string> search_vectors_rabitq4(
        std::span<const float> vector,
        size_t top_k = 10,
        std::string_view ns = "",
        std::string_view metric = "cosine"
    ) {
        return search_vectors_impl("search_vectors_rabitq4", vector, top_k, ns, metric);
    }

    [[nodiscard]] Result<std::string> hybrid_search(
        std::string_view query,
        std::span<const float> vector = {},
        size_t top_k = 10,
        std::string_view ns = ""
    ) {
        if (!detail::all_finite(vector)) return detail::non_finite("vector");
        std::string req = "{\"op\":\"hybrid_search\",\"query\":" + detail::json_escape(query) +
                          ",\"top_k\":" + std::to_string(top_k);
        if (!ns.empty()) req += ",\"namespace\":" + detail::json_escape(ns);
        if (!vector.empty()) {
            req += ",\"vector\":[";
            for (size_t i = 0; i < vector.size(); ++i) {
                if (i > 0) req.push_back(',');
                req += detail::format_number(static_cast<double>(vector[i]));
            }
            req.push_back(']');
        }
        req.push_back('}');
        return exec_json(req);
    }

    // ── Prolly-Tree O(d log N) Sync (Direct C-ABI) ───────────────────────────────────────────────

    [[nodiscard]] Result<std::string> prolly_summary_json() const {
        if (!handle_) return closed_err();
        char* out = traject_edge_prolly_summary_json(handle_.get());
        if (out == nullptr) {
            return EdgeError{ErrorCode::ExecutionFailed, detail::last_error_or("prolly_summary_json failed")};
        }
        std::string s(out);
        traject_edge_free_str(out);
        return s;
    }

    [[nodiscard]] Result<std::string> prolly_children_json(std::string_view hashes_json) const {
        if (!handle_) return closed_err();
        char* out = traject_edge_prolly_children_json(handle_.get(), hashes_json.data(), hashes_json.size());
        if (out == nullptr) {
            return EdgeError{ErrorCode::ExecutionFailed, detail::last_error_or("prolly_children_json failed")};
        }
        std::string s(out);
        traject_edge_free_str(out);
        return s;
    }

    [[nodiscard]] Result<std::string> build_delta_for_keys_json(std::string_view keys_json) const {
        if (!handle_) return closed_err();
        char* out = traject_edge_build_delta_for_keys_json(handle_.get(), keys_json.data(), keys_json.size());
        if (out == nullptr) {
            return EdgeError{ErrorCode::ExecutionFailed, detail::last_error_or("build_delta_for_keys_json failed")};
        }
        std::string s(out);
        traject_edge_free_str(out);
        return s;
    }

    [[nodiscard]] Result<std::string> apply_sync_delta_json(std::string_view delta_json) {
        if (!handle_) return closed_err();
        if (delta_json.empty()) {
            return EdgeError{ErrorCode::InvalidArgument, "delta_json must not be empty"};
        }
        uint8_t* out_ptr = nullptr;
        size_t out_len = 0;
        int32_t rc = traject_edge_apply_sync_delta_json(
            handle_.get(), delta_json.data(), delta_json.size(), &out_ptr, &out_len
        );
        return take_out_json(rc, out_ptr, out_len, ErrorCode::ExecutionFailed, "apply_sync_delta_json failed");
    }

    [[nodiscard]] Result<std::string> sync_manifest() { return exec_json("{\"op\":\"sync_manifest\"}"); }

    // Apply each page before reusing the original receiver manifest with next_cursor.
    [[nodiscard]] Result<std::string> build_sync_delta(std::string_view manifest_json, size_t cursor = 0) {
        return exec_json("{\"op\":\"build_sync_delta\",\"remote_manifest_json\":" +
                         detail::json_escape(manifest_json) + ",\"cursor\":" + std::to_string(cursor) + "}");
    }

    // ── Context-Compaction DAG Ledger (Direct C-ABI) ─────────────────────────────────────────────

    [[nodiscard]] Result<std::string> compaction_record_json(std::string_view req_json) {
        if (!handle_) return closed_err();
        uint8_t* out_ptr = nullptr;
        size_t out_len = 0;
        int32_t rc = tdb_edge_compaction_record_json(
            handle_.get(), req_json.data(), req_json.size(), &out_ptr, &out_len
        );
        return take_out_json(rc, out_ptr, out_len, ErrorCode::CompactionFailed, "compaction_record failed");
    }

    [[nodiscard]] Result<std::string> compaction_rehydrate_json(
        std::string_view trace_id,
        std::string_view mode = "full_lossless"
    ) const {
        if (!handle_) return closed_err();
        uint8_t* out_ptr = nullptr;
        size_t out_len = 0;
        int32_t rc = tdb_edge_compaction_rehydrate_json(
            handle_.get(), trace_id.data(), trace_id.size(), mode.data(), mode.size(), &out_ptr, &out_len
        );
        return take_out_json(rc, out_ptr, out_len, ErrorCode::CompactionFailed, "compaction_rehydrate failed");
    }

    [[nodiscard]] Result<std::string> compaction_analyze_json(std::string_view trace_id) const {
        if (!handle_) return closed_err();
        uint8_t* out_ptr = nullptr;
        size_t out_len = 0;
        int32_t rc = tdb_edge_compaction_analyze_json(
            handle_.get(), trace_id.data(), trace_id.size(), &out_ptr, &out_len
        );
        return take_out_json(rc, out_ptr, out_len, ErrorCode::CompactionFailed, "compaction_analyze failed");
    }

    [[nodiscard]] Result<std::string> compaction_prolly_summary() {
        return exec_json("{\"op\":\"compaction_prolly_summary\"}");
    }

    [[nodiscard]] Result<std::string> compaction_export_delta() {
        return exec_json("{\"op\":\"compaction_export_delta\"}");
    }

    [[nodiscard]] Result<std::string> compaction_apply_delta(std::span<const std::byte> delta_bytes) {
        std::string b64 = detail::base64_encode(delta_bytes);
        return exec_json("{\"op\":\"compaction_apply_delta\",\"data_b64\":" + detail::json_escape(b64) + "}");
    }

    // ── Encrypted Shadow-Mode Flight-Data Recorder (Direct C-ABI) ────────────────────────────────

    [[nodiscard]] Result<std::string> flight_configure(
        size_t max_ring_bytes,
        int64_t max_ring_duration_ms
    ) {
        return exec_json(
            "{\"op\":\"flight_configure\",\"max_ring_bytes\":" + std::to_string(max_ring_bytes) +
            ",\"max_ring_duration_ms\":" + std::to_string(max_ring_duration_ms) + "}"
        );
    }

    [[nodiscard]] Result<void> flight_deploy_policy_json(std::string_view policy_json) {
        if (!handle_) return closed_err();
        int32_t rc = tdb_edge_flight_deploy_policy_json(
            handle_.get(), policy_json.data(), policy_json.size()
        );
        if (rc != 0) {
            return EdgeError{ErrorCode::FlightRecorderFailed, detail::last_error_or("flight_deploy_policy failed")};
        }
        return {};
    }

    [[nodiscard]] Result<std::string> flight_ingest_frame_json(std::string_view frame_json) {
        if (!handle_) return closed_err();
        uint8_t* out_ptr = nullptr;
        size_t out_len = 0;
        int32_t rc = tdb_edge_flight_ingest_frame_json(
            handle_.get(), frame_json.data(), frame_json.size(), &out_ptr, &out_len
        );
        return take_out_json(rc, out_ptr, out_len, ErrorCode::FlightRecorderFailed, "flight_ingest_frame failed");
    }

    [[nodiscard]] Result<std::string> flight_ingest_frame(
        int64_t timestamp_ms,
        std::string_view modality,
        std::span<const std::byte> payload,
        const std::map<std::string, double>& metrics = {},
        uint8_t camera_id = 0
    ) {
        for (const auto& [name, value] : metrics) {
            if (!std::isfinite(value)) return detail::non_finite(name);
        }
        std::string req = "{\"timestamp_ms\":" + std::to_string(timestamp_ms) +
                          ",\"modality\":" + detail::json_escape(modality) +
                          ",\"camera_id\":" + std::to_string(camera_id);
        if (!payload.empty()) {
            req += ",\"payload_b64\":" + detail::json_escape(detail::base64_encode(payload));
        }
        if (!metrics.empty()) {
            req += ",\"metrics\":{";
            bool first = true;
            for (const auto& [k, v] : metrics) {
                if (!first) req.push_back(',');
                first = false;
                req += detail::json_escape(k) + ":" + detail::format_number(v);
            }
            req.push_back('}');
        }
        req.push_back('}');
        return flight_ingest_frame_json(req);
    }

    [[nodiscard]] Result<std::string> flight_ingest_frame_text(
        int64_t timestamp_ms,
        std::string_view modality,
        std::string_view payload_text,
        const std::map<std::string, double>& metrics = {},
        uint8_t camera_id = 0
    ) {
        for (const auto& [name, value] : metrics) {
            if (!std::isfinite(value)) return detail::non_finite(name);
        }
        std::string req = "{\"timestamp_ms\":" + std::to_string(timestamp_ms) +
                          ",\"modality\":" + detail::json_escape(modality) +
                          ",\"camera_id\":" + std::to_string(camera_id) +
                          ",\"payload_text\":" + detail::json_escape(payload_text);
        if (!metrics.empty()) {
            req += ",\"metrics\":{";
            bool first = true;
            for (const auto& [k, v] : metrics) {
                if (!first) req.push_back(',');
                first = false;
                req += detail::json_escape(k) + ":" + detail::format_number(v);
            }
            req.push_back('}');
        }
        req.push_back('}');
        return flight_ingest_frame_json(req);
    }

    [[nodiscard]] Result<std::string> flight_close_completed_clips(int64_t now_ms) {
        return exec_json("{\"op\":\"flight_close_completed_clips\",\"now_ms\":" + std::to_string(now_ms) + "}");
    }

    // Explicit shutdown only. Active windows are shortened to their last captured frame.
    [[nodiscard]] Result<std::string> flight_flush_clips() {
        return exec_json("{\"op\":\"flight_flush_clips\"}");
    }

    [[nodiscard]] Result<std::string> flight_drain_clips_json(size_t max_bytes = 1024 * 1024) {
        if (!handle_) return closed_err();
        uint8_t* out_ptr = nullptr;
        size_t out_len = 0;
        int32_t rc = tdb_edge_flight_drain_clips_json(handle_.get(), max_bytes, &out_ptr, &out_len);
        return take_out_json(rc, out_ptr, out_len, ErrorCode::FlightRecorderFailed, "flight_drain_clips failed");
    }

    [[nodiscard]] Result<std::vector<FlightClip>> flight_drain_clips(size_t max_bytes = 1024 * 1024) {
        auto raw_res = flight_drain_clips_json(max_bytes);
        if (!raw_res) return raw_res.error();
        const std::string& raw = raw_res.value();
        auto objs = detail::split_json_array_objects(raw, "clips");
        std::vector<FlightClip> clips;
        clips.reserve(objs.size());
        for (std::string_view obj : objs) {
            FlightClip clip;
            clip.clip_id = detail::extract_json_string(obj, "clip_id").value_or("");
            clip.priority = static_cast<uint8_t>(detail::extract_json_i64(obj, "priority").value_or(255));
            clip.primary_rule_id = detail::extract_json_string(obj, "primary_rule_id").value_or("");
            clip.encrypted = detail::extract_json_bool(obj, "encrypted").value_or(false);
            clip.window_start_ms = detail::extract_json_i64(obj, "window_start_ms").value_or(0);
            clip.window_end_ms = detail::extract_json_i64(obj, "window_end_ms").value_or(0);
            clip.frame_count = static_cast<size_t>(detail::extract_json_i64(obj, "frame_count").value_or(0));
            clip.sealed_bytes_len =
                static_cast<size_t>(detail::extract_json_i64(obj, "sealed_bytes_len").value_or(0));
            auto b64 = detail::extract_json_string(obj, "tdfr_b64").value_or("");
            if (!b64.empty()) {
                auto dec = detail::base64_decode(b64);
                if (!dec) return dec.error();
                clip.tdfr_bytes = std::move(dec.value());
            }
            clips.push_back(std::move(clip));
        }
        return clips;
    }

    [[nodiscard]] Result<bool> flight_ack_clip(std::string_view clip_id_hex) {
        if (!handle_) return closed_err();
        int32_t rc = tdb_edge_flight_ack_clip(handle_.get(), clip_id_hex.data(), clip_id_hex.size());
        if (rc < 0) {
            return EdgeError{ErrorCode::FlightRecorderFailed, detail::last_error_or("flight_ack_clip failed")};
        }
        return rc == 1;
    }

    [[nodiscard]] Result<bool> flight_nack_clip(std::string_view clip_id_hex) {
        if (!handle_) return closed_err();
        int32_t rc = tdb_edge_flight_nack_clip(handle_.get(), clip_id_hex.data(), clip_id_hex.size());
        if (rc < 0) {
            return EdgeError{ErrorCode::FlightRecorderFailed, detail::last_error_or("flight_nack_clip failed")};
        }
        return rc == 1;
    }

    [[nodiscard]] Result<std::string> flight_stats() { return exec_json("{\"op\":\"flight_stats\"}"); }

private:
    explicit EdgeDb(TrajectEdgeHandle* h) noexcept : handle_(h) {}

    static EdgeError closed_err() {
        return EdgeError{ErrorCode::ClosedHandle, "EdgeDb handle is closed"};
    }

    [[nodiscard]] Result<std::string> search_vectors_impl(
        std::string_view op,
        std::span<const float> vector,
        size_t top_k,
        std::string_view ns,
        std::string_view metric
    ) {
        if (!detail::all_finite(vector)) return detail::non_finite("vector");
        std::string req = "{\"op\":" + detail::json_escape(op) +
                          ",\"top_k\":" + std::to_string(top_k) +
                          ",\"metric\":" + detail::json_escape(metric) +
                          ",\"vector\":[";
        for (size_t i = 0; i < vector.size(); ++i) {
            if (i > 0) req.push_back(',');
            req += detail::format_number(static_cast<double>(vector[i]));
        }
        req.push_back(']');
        if (!ns.empty()) req += ",\"namespace\":" + detail::json_escape(ns);
        req.push_back('}');
        return exec_json(req);
    }

    static Result<std::string> take_out_json(
        int32_t rc,
        uint8_t* out_ptr,
        size_t out_len,
        ErrorCode err_code,
        std::string_view fallback_msg
    ) {
        if (rc != 0) {
            if (out_ptr != nullptr && out_len > 0) {
                traject_edge_free_bytes(out_ptr, out_len);
            }
            return EdgeError{err_code, detail::last_error_or(fallback_msg)};
        }
        if (out_ptr == nullptr || out_len == 0) {
            return std::string("{}");
        }
        std::string s(reinterpret_cast<const char*>(out_ptr), out_len);
        traject_edge_free_bytes(out_ptr, out_len);
        return s;
    }

    std::unique_ptr<TrajectEdgeHandle, HandleDeleter> handle_;
};

}  // namespace trajectdb
