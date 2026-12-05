#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace sshmon {

constexpr const char* kDefaultConfigPath = "/etc/ssh-monitor/agent.json";
constexpr const char* kServiceUser = "ssh-monitor";

struct Config {
    std::string apiUrl;          // default for `register`; the credential stores the URL it is bound to
    std::string caFile;          // optional CA bundle replacing the system one (private PKI); TLS verification is never disabled
    std::string source = "auto"; // auto | journal | file
    std::vector<std::string> logFiles = {"/var/log/auth.log", "/var/log/secure"};
    // nginx access logs ("combined" format) to monitor; empty = HTTP monitoring off.
    // Never list the threat-watch vhost's own log: every batch sent would log a line -> event -> endless loop.
    std::vector<std::string> nginxAccessLogs;
    bool backfill = false;
    std::string dbPath = "/var/lib/ssh-monitor/events.db";
    std::string credentialPath = "/var/lib/ssh-monitor/credential.json";
    int batchSize = 100;
    int sendIntervalSec = 5;
    int heartbeatIntervalSec = 60;
    int64_t maxQueueBytes = 100LL * 1024 * 1024;
    int64_t maxQueueAgeSec = 7LL * 24 * 3600;
    std::string logLevel = "info";
};

struct Credential {
    std::string apiUrl;
    std::string agentId;
    std::string secret;
};

// Throws std::runtime_error on unreadable file / invalid JSON / wrong types. Missing keys keep defaults.
Config loadConfig(const std::string& path);
// Returns human-readable problems; empty means valid.
std::vector<std::string> validateConfig(const Config& cfg);
bool isHttpsUrl(const std::string& url);

std::optional<Credential> loadCredential(const std::string& path);
// Atomic write, mode 0600; when running as root the file is handed to the service user.
void saveCredential(const std::string& path, const Credential& cred);

}  // namespace sshmon
