#include "sshmon/config.hpp"

#include <fcntl.h>
#include <pwd.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <nlohmann/json.hpp>
#include <stdexcept>

#include "sshmon/log.hpp"

namespace sshmon {

namespace {
template <typename T>
void get(const nlohmann::json& j, const char* key, T& out) {
    if (j.contains(key) && !j[key].is_null()) out = j[key].get<T>();
}
}  // namespace

bool isHttpsUrl(const std::string& url) { return url.rfind("https://", 0) == 0 && url.size() > 8; }

Config loadConfig(const std::string& path) {
    std::ifstream in(path);
    if (!in) throw std::runtime_error("cannot read config " + path + ": " + std::strerror(errno));
    Config c;
    try {
        auto j = nlohmann::json::parse(in);
        get(j, "apiUrl", c.apiUrl);
        get(j, "caFile", c.caFile);
        get(j, "source", c.source);
        get(j, "logFiles", c.logFiles);
        get(j, "nginxAccessLogs", c.nginxAccessLogs);
        get(j, "backfill", c.backfill);
        get(j, "dbPath", c.dbPath);
        get(j, "credentialPath", c.credentialPath);
        get(j, "batchSize", c.batchSize);
        get(j, "sendIntervalSec", c.sendIntervalSec);
        get(j, "heartbeatIntervalSec", c.heartbeatIntervalSec);
        get(j, "maxQueueBytes", c.maxQueueBytes);
        get(j, "maxQueueAgeSec", c.maxQueueAgeSec);
        get(j, "logLevel", c.logLevel);
    } catch (const nlohmann::json::exception& e) {
        throw std::runtime_error("invalid config " + path + ": " + e.what());
    }
    return c;
}

std::vector<std::string> validateConfig(const Config& c) {
    std::vector<std::string> err;
    if (!c.apiUrl.empty() && !isHttpsUrl(c.apiUrl)) err.push_back("apiUrl must start with https://");
    if (c.source != "auto" && c.source != "journal" && c.source != "file")
        err.push_back("source must be auto, journal or file");
    if (c.source == "file" && c.logFiles.empty()) err.push_back("logFiles is empty");
    for (const auto& f : c.nginxAccessLogs)
        if (f.empty() || f[0] != '/') err.push_back("nginxAccessLogs entries must be absolute paths");
    if (c.dbPath.empty()) err.push_back("dbPath is empty");
    if (c.credentialPath.empty()) err.push_back("credentialPath is empty");
    if (c.batchSize < 1 || c.batchSize > 100) err.push_back("batchSize must be 1..100 (API limit)");
    if (c.sendIntervalSec < 1 || c.sendIntervalSec > 3600) err.push_back("sendIntervalSec must be 1..3600");
    if (c.heartbeatIntervalSec < 10 || c.heartbeatIntervalSec > 3600) err.push_back("heartbeatIntervalSec must be 10..3600");
    if (c.maxQueueBytes < 1024 * 1024) err.push_back("maxQueueBytes must be >= 1 MiB");
    if (c.maxQueueAgeSec < 3600) err.push_back("maxQueueAgeSec must be >= 3600");
    Level l;
    if (!parseLogLevel(c.logLevel, l)) err.push_back("logLevel must be error, warn, info or debug");
    return err;
}

std::optional<Credential> loadCredential(const std::string& path) {
    std::ifstream in(path);
    if (!in) return std::nullopt;
    try {
        auto j = nlohmann::json::parse(in);
        Credential c{j.at("apiUrl").get<std::string>(), j.at("agentId").get<std::string>(),
                     j.at("credential").get<std::string>()};
        if (!isHttpsUrl(c.apiUrl) || c.agentId.empty() || c.secret.empty()) return std::nullopt;
        return c;
    } catch (const nlohmann::json::exception&) {
        log(Level::Error, "credential file " + path + " is corrupt");
        return std::nullopt;
    }
}

void saveCredential(const std::string& path, const Credential& cred) {
    std::string data = nlohmann::json{{"apiUrl", cred.apiUrl}, {"agentId", cred.agentId}, {"credential", cred.secret}}.dump(2);
    std::string tmp = path + ".tmp";
    ::unlink(tmp.c_str());
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) throw std::runtime_error("cannot create " + tmp + ": " + std::strerror(errno));
    bool ok = ::write(fd, data.data(), data.size()) == static_cast<ssize_t>(data.size()) && ::fsync(fd) == 0;
    if (ok && ::geteuid() == 0) {
        if (passwd* pw = ::getpwnam(kServiceUser)) ok = ::fchown(fd, pw->pw_uid, pw->pw_gid) == 0;
    }
    ::close(fd);
    if (!ok || ::rename(tmp.c_str(), path.c_str()) != 0) {
        int e = errno;
        ::unlink(tmp.c_str());
        throw std::runtime_error("cannot write " + path + ": " + std::strerror(e));
    }
}

}  // namespace sshmon
