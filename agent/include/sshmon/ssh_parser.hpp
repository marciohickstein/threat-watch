#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace sshmon {

constexpr std::size_t kMaxMessageBytes = 16 * 1024;

struct SshEvent {
    // authentication_failed | invalid_user | authentication_accepted | connection_closed | unknown
    std::string eventType;
    int64_t timestampUs = 0;
    std::optional<std::string> sourceIp;
    std::optional<int> sourcePort;
    std::optional<std::string> username;
    std::optional<std::string> method;
    // Only for "unknown": fixed code for recognised scanner/bot lines (never raw log text).
    // kex_negotiation_failed | invalid_banner | auth_timeout | no_identification | protocol_mismatch
    std::optional<std::string> reason;
    bool truncated = false;
};

// Converts one sshd message (the text after "sshd[pid]: ") into a typed event.
// Returns nullopt for known noise that duplicates other lines (PAM).
std::optional<SshEvent> parseSshMessage(std::string_view message, int64_t timestampUs);

struct SyslogLine {
    int64_t timestampUs = 0;
    std::string ident;    // program name without [pid]
    std::string message;
};

// Parses an auth.log line, RFC3339 ("2026-11-29T00:10:23.77-03:00 host prog[1]: msg")
// or classic ("Nov 29 13:17:52 host prog[1]: msg", local time; year inferred from nowUs).
std::optional<SyslogLine> parseSyslogLine(std::string_view line, int64_t nowUs);

bool isValidIp(const std::string& ip);

}  // namespace sshmon
