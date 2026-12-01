#pragma once
#include <cstdint>
#include <string>

#include "sshmon/ssh_parser.hpp"

namespace sshmon {

std::string newUuidV4();
std::string isoUtc(int64_t timestampUs);  // 2026-11-29T16:00:00.123Z
int64_t nowUs();
// API payload (schemaVersion 1); missing fields are omitted.
std::string toPayload(const SshEvent& ev, const std::string& eventId);

}  // namespace sshmon
