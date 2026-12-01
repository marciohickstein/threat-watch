#pragma once
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <string>

#include "sshmon/config.hpp"

namespace sshmon {

// Coordinates the collector thread (collect -> parse -> persist) and the
// transport thread (batches + heartbeat). Each thread owns its own SQLite connection.
class AgentService {
public:
    AgentService(Config cfg, Credential cred);
    void run();   // blocks until stop()
    void stop();  // async-signal-unsafe: call from a normal thread (see main's sigwait)

private:
    void collectLoop();
    void transportLoop();
    bool waitFor(int64_t ms);  // false when stopping
    void sendHeartbeat(class HttpClient& http, class Storage& db);

    Config cfg_;
    Credential cred_;
    std::mutex mu_;
    std::condition_variable cv_;
    std::atomic<bool> stopping_{false};

    int64_t startedUs_;
    std::atomic<int64_t> lastEventUs_{0}, lastSendUs_{0};
    std::atomic<uint64_t> errors_{0}, unknownDropped_{0}, gaps_{0};
    std::atomic<int> collectorState_{0};  // index into kStates in the .cpp
    std::atomic<bool> authFailed_{false};
};

}  // namespace sshmon
