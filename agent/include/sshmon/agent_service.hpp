#pragma once
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

#include "sshmon/config.hpp"
#include "sshmon/storage.hpp"

namespace sshmon {

class Collector;
struct RawEntry;

// Coordinates the collector thread (collect -> parse -> persist) and the
// transport thread (batches + heartbeat). Each thread owns its own SQLite connection.
class AgentService {
public:
    AgentService(Config cfg, Credential cred);
    void run();   // blocks until stop()
    void stop();  // async-signal-unsafe: call from a normal thread (see main's sigwait)

private:
    struct Slot {  // health of one collection loop, merged into the heartbeat
        std::atomic<int> state{0};  // index into kStates in the .cpp
        std::atomic<uint64_t> gaps{0};
    };
    using MakeCollector = std::function<std::unique_ptr<Collector>()>;
    using ToItem = std::function<std::optional<Storage::Item>(const RawEntry&)>;
    void collectLoop(const MakeCollector& make, const ToItem& toItem, Slot& slot);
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
    std::atomic<uint64_t> errors_{0}, unknownDropped_{0};
    std::deque<Slot> slots_;  // filled in run() before any thread starts; deque never moves its elements
    std::atomic<bool> authFailed_{false};
};

}  // namespace sshmon
