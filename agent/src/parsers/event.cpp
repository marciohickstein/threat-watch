#include "sshmon/event.hpp"

#include <chrono>
#include <cstdio>
#include <ctime>
#include <nlohmann/json.hpp>
#include <random>

namespace sshmon {

std::string newUuidV4() {
    static thread_local std::random_device rd;  // getrandom() on Linux
    unsigned char b[16];
    for (int i = 0; i < 16; i += 4) {
        auto v = rd();
        for (int j = 0; j < 4; ++j) b[i + j] = static_cast<unsigned char>(v >> (8 * j));
    }
    b[6] = static_cast<unsigned char>((b[6] & 0x0f) | 0x40);
    b[8] = static_cast<unsigned char>((b[8] & 0x3f) | 0x80);
    char out[37];
    std::snprintf(out, sizeof out, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", b[0], b[1],
                  b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return out;
}

int64_t nowUs() {
    using namespace std::chrono;
    return duration_cast<microseconds>(system_clock::now().time_since_epoch()).count();
}

std::string isoUtc(int64_t us) {
    std::time_t t = static_cast<std::time_t>(us / 1000000);
    std::tm tm{};
    gmtime_r(&t, &tm);
    char buf[64];  // sized for any int fields, silences -Wformat-truncation
    std::snprintf(buf, sizeof buf, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                  tm.tm_hour, tm.tm_min, tm.tm_sec, static_cast<int>((us % 1000000) / 1000));
    return buf;
}

std::string toPayload(const SshEvent& ev, const std::string& eventId) {
    nlohmann::json j = {{"schemaVersion", 1},
                        {"eventId", eventId},
                        {"service", "ssh"},
                        {"eventType", ev.eventType},
                        {"timestamp", isoUtc(ev.timestampUs)}};
    if (ev.sourceIp) j["sourceIp"] = *ev.sourceIp;
    if (ev.sourcePort) j["sourcePort"] = *ev.sourcePort;
    if (ev.username) j["username"] = *ev.username;
    if (ev.method) j["method"] = *ev.method;
    if (ev.reason) j["reason"] = *ev.reason;
    if (ev.truncated) j["truncated"] = true;
    // Usernames come from attackers and may be invalid UTF-8: replace instead of throwing.
    return j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

std::string toPayload(const HttpEvent& ev, const std::string& eventId) {
    nlohmann::json j = {{"schemaVersion", 1},       {"eventId", eventId},          {"service", "http"},
                        {"eventType", "http_request"}, {"timestamp", isoUtc(ev.timestampUs)}, {"sourceIp", ev.sourceIp},
                        {"httpStatus", ev.status},  {"path", ev.path}};
    if (!ev.method.empty()) j["method"] = ev.method;
    if (ev.truncated) j["truncated"] = true;
    // Paths come from attackers and may be invalid UTF-8: replace instead of throwing.
    return j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

}  // namespace sshmon
