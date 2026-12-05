#pragma once
#include <cstdint>
#include <string>

#include "sshmon/nginx_parser.hpp"
#include "sshmon/ssh_parser.hpp"

namespace sshmon {

std::string newUuidV4();
std::string isoUtc(int64_t timestampUs);  // 2026-11-29T16:00:00.123Z
int64_t nowUs();
// API payload (schemaVersion 1); missing fields are omitted.
std::string toPayload(const SshEvent& ev, const std::string& eventId);
std::string toPayload(const HttpEvent& ev, const std::string& eventId);

}  // namespace sshmon
