#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

struct sqlite3;

namespace sshmon {

// Persistent event queue + read checkpoints. One instance per thread (one SQLite connection each).
class Storage {
public:
    struct Item {
        std::string id;
        std::string payload;
    };
    struct Stats {
        int64_t pending = 0;
        int64_t bytes = 0;
        int64_t oldestCreatedAt = 0;  // unix seconds, 0 when empty
        int64_t rejected = 0;
    };

    explicit Storage(const std::string& path);  // throws std::runtime_error
    ~Storage();
    Storage(const Storage&) = delete;
    Storage& operator=(const Storage&) = delete;

    // Events and the new checkpoint are committed in one transaction.
    void persist(const std::vector<Item>& events, const std::string& source, const std::string& position);
    std::optional<std::string> checkpoint(const std::string& source);
    std::vector<std::pair<std::string, std::string>> checkpoints();
    std::vector<Item> fetchBatch(int limit);
    void remove(const std::vector<std::string>& ids);
    void markAttempt(const std::vector<std::string>& ids);
    // Moves a permanently rejected event out of the queue so it stops blocking delivery.
    void isolate(const std::string& id, const std::string& reason);
    Stats stats();

private:
    void exec(const char* sql);
    void migrate();
    sqlite3* db_ = nullptr;
};

}  // namespace sshmon
