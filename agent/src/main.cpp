#include <curl/curl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

#include <cctype>
#include <cstring>
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>
#include <string>
#include <thread>

#include "sshmon/agent_service.hpp"
#include "sshmon/config.hpp"
#include "sshmon/event.hpp"
#include "sshmon/http_transport.hpp"
#include "sshmon/log.hpp"
#include "sshmon/storage.hpp"

using namespace sshmon;

namespace {

int usage() {
    std::cerr << "usage: ssh-monitor-agent <run|register|status|validate-config|version> [--config PATH] [--url URL]\n"
                 "  register reads the one-time installation token from stdin (never from arguments)\n";
    return 2;
}

Config loadOrDefault(const std::string& path, bool required) {
    struct stat st{};
    if (!required && ::stat(path.c_str(), &st) != 0) return Config{};
    return loadConfig(path);
}

std::string readToken() {
    bool tty = ::isatty(STDIN_FILENO);
    termios old{};
    if (tty) {
        std::cerr << "Installation token: " << std::flush;
        tcgetattr(STDIN_FILENO, &old);
        termios noecho = old;
        noecho.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        tcsetattr(STDIN_FILENO, TCSANOW, &noecho);
    }
    std::string token;
    std::getline(std::cin, token);
    if (tty) {
        tcsetattr(STDIN_FILENO, TCSANOW, &old);
        std::cerr << "\n";
    }
    while (!token.empty() && std::isspace(static_cast<unsigned char>(token.back()))) token.pop_back();
    return token;
}

std::string osName() {
    std::ifstream in("/etc/os-release");
    for (std::string line; std::getline(in, line);)
        if (line.rfind("PRETTY_NAME=", 0) == 0) {
            auto v = line.substr(12);
            if (v.size() >= 2 && v.front() == '"') v = v.substr(1, v.size() - 2);
            return v;
        }
    return "unknown";
}

int cmdRegister(const Config& cfg, std::string url) {
    if (url.empty()) url = cfg.apiUrl;
    if (!isHttpsUrl(url)) {
        std::cerr << "error: --url https://... is required (or apiUrl in config)\n";
        return 2;
    }
    std::string token = readToken();
    if (token.empty()) {
        std::cerr << "error: empty token\n";
        return 2;
    }
    char host[256] = {};
    ::gethostname(host, sizeof host - 1);
    nlohmann::json body = {{"hostname", host}, {"os", osName()}, {"version", SSHMON_VERSION}};
    HttpClient http(url, cfg.caFile);
    auto r = http.postJson("/api/v1/agents/register", body.dump(), token);
    if (r.status < 200 || r.status >= 300) {
        std::cerr << "error: registration failed: " << (r.status ? "HTTP " + std::to_string(r.status) : r.error) << "\n";
        return 1;
    }
    auto j = nlohmann::json::parse(r.body, nullptr, false);
    if (j.is_discarded() || !j.contains("agentId") || !j.contains("credential") || !j["agentId"].is_string() ||
        !j["credential"].is_string()) {
        std::cerr << "error: invalid registration response\n";
        return 1;
    }
    saveCredential(cfg.credentialPath, {url, j["agentId"].get<std::string>(), j["credential"].get<std::string>()});
    std::cout << "registered as agent " << j["agentId"].get<std::string>() << "\n";
    return 0;
}

int cmdStatus(const Config& cfg) {
    auto cred = loadCredential(cfg.credentialPath);
    std::cout << "registered: " << (cred ? "yes, agent " + cred->agentId + " -> " + cred->apiUrl : "no") << "\n";
    struct stat st{};
    if (::stat(cfg.dbPath.c_str(), &st) != 0) {
        std::cout << "queue: no database yet (" << cfg.dbPath << ")\n";
        return cred ? 0 : 1;
    }
    // As root, act as the DB owner so SQLite never creates root-owned -wal/-shm files the service can't open.
    if (::geteuid() == 0 && st.st_uid != 0 && (::setgid(st.st_gid) != 0 || ::setuid(st.st_uid) != 0)) {
        std::cerr << "error: cannot drop privileges to the database owner\n";
        return 1;
    }
    Storage db(cfg.dbPath);
    auto s = db.stats();
    std::cout << "queue: " << s.pending << " pending, " << s.bytes << " bytes"
              << (s.oldestCreatedAt ? ", oldest " + isoUtc(s.oldestCreatedAt * 1000000) : "") << "\n"
              << "rejected (isolated): " << s.rejected << "\n";
    for (const auto& [source, pos] : db.checkpoints()) std::cout << "checkpoint " << source << ": " << pos << "\n";
    return cred ? 0 : 1;
}

int cmdRun(const Config& cfg) {
    auto cred = loadCredential(cfg.credentialPath);
    if (!cred) {
        log(Level::Error, "agent is not registered (" + cfg.credentialPath + "); run `ssh-monitor-agent register` first");
        return 1;
    }
    // Block signals in every thread; a dedicated sigwait turns them into a clean stop().
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGINT);
    pthread_sigmask(SIG_BLOCK, &set, nullptr);
    AgentService svc(cfg, *cred);  // throws (exit 1) if the database cannot be opened
    std::thread sig([set, &svc] {
        int s = 0;
        sigwait(&set, &s);
        log(Level::Info, std::string("received ") + strsignal(s) + ", stopping");
        svc.stop();
    });
    svc.run();   // returns only after stop(), i.e. after a signal
    sig.join();  // svc must outlive the signal thread's stop() call
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) return usage();
    std::string cmd = argv[1], configPath = kDefaultConfigPath, url;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--config" && i + 1 < argc) configPath = argv[++i];
        else if (a == "--url" && i + 1 < argc) url = argv[++i];
        else return usage();
    }
    if (cmd == "version") {
        std::cout << "ssh-monitor-agent " SSHMON_VERSION "\n";
        return 0;
    }
    ::umask(077);
    curl_global_init(CURL_GLOBAL_DEFAULT);
    try {
        Config cfg = loadOrDefault(configPath, cmd == "run" || cmd == "validate-config");
        auto errors = validateConfig(cfg);
        if (cmd == "validate-config") {
            for (const auto& e : errors) std::cerr << "error: " << e << "\n";
            if (errors.empty()) std::cout << "config OK\n";
            return errors.empty() ? 0 : 1;
        }
        if (!errors.empty()) {
            for (const auto& e : errors) log(Level::Error, "config: " + e);
            return 1;
        }
        Level lvl;
        if (parseLogLevel(cfg.logLevel, lvl)) setLogLevel(lvl);
        if (cmd == "run") return cmdRun(cfg);
        if (cmd == "register") return cmdRegister(cfg, url);
        if (cmd == "status") return cmdStatus(cfg);
    } catch (const std::exception& e) {
        log(Level::Error, e.what());
        return 1;
    }
    return usage();
}
