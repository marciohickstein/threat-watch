#include "sshmon/log.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <map>
#include <mutex>

namespace sshmon {
namespace {
std::atomic<int> gLevel{static_cast<int>(Level::Info)};
std::mutex gMutex;
}  // namespace

void setLogLevel(Level level) { gLevel = static_cast<int>(level); }

bool parseLogLevel(const std::string& name, Level& out) {
    static const std::map<std::string, Level> m = {
        {"error", Level::Error}, {"warn", Level::Warn}, {"info", Level::Info}, {"debug", Level::Debug}};
    auto it = m.find(name);
    if (it == m.end()) return false;
    out = it->second;
    return true;
}

void log(Level level, const std::string& msg) {
    if (static_cast<int>(level) > gLevel) return;
    std::lock_guard<std::mutex> lock(gMutex);
    std::fprintf(stderr, "<%d>%s\n", static_cast<int>(level), msg.c_str());
    std::fflush(stderr);
}

void logLimited(Level level, const std::string& key, int seconds, const std::string& msg) {
    static std::map<std::string, std::chrono::steady_clock::time_point> last;
    auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> lock(gMutex);
        auto it = last.find(key);
        if (it != last.end() && now - it->second < std::chrono::seconds(seconds)) return;
        last[key] = now;
    }
    log(level, msg);
}

}  // namespace sshmon
