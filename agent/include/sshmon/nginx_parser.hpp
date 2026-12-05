#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace sshmon {

constexpr std::size_t kMaxPathBytes = 2048;

struct HttpEvent {
    int64_t timestampUs = 0;
    std::string sourceIp;
    std::string method;  // empty for malformed requests ("-", TLS bytes on :80)
    std::string path;    // request target with query string, cut at kMaxPathBytes
    int status = 0;
    bool truncated = false;
};

// Parses one nginx access.log line in the default "combined" format:
// 1.2.3.4 - user [10/Oct/2026:13:55:36 -0300] "GET /path?q HTTP/1.1" 404 123 "ref" "ua"
// Returns nullopt for lines in any other format.
std::optional<HttpEvent> parseNginxLine(std::string_view line);

}  // namespace sshmon
