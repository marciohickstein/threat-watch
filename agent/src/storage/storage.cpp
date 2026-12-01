#include "sshmon/storage.hpp"

#include <sqlite3.h>

#include <ctime>
#include <stdexcept>

namespace sshmon {
namespace {

class Stmt {
public:
    Stmt(sqlite3* db, const char* sql) : db_(db) {
        if (sqlite3_prepare_v2(db, sql, -1, &s_, nullptr) != SQLITE_OK) fail();
    }
    ~Stmt() { sqlite3_finalize(s_); }
    Stmt& bind(int i, const std::string& v) {
        sqlite3_bind_text(s_, i, v.data(), static_cast<int>(v.size()), SQLITE_TRANSIENT);
        return *this;
    }
    Stmt& bind(int i, int64_t v) {
        sqlite3_bind_int64(s_, i, v);
        return *this;
    }
    bool step() {
        int rc = sqlite3_step(s_);
        if (rc == SQLITE_ROW) return true;
        if (rc != SQLITE_DONE) fail();
        return false;
    }
    void reset() {
        sqlite3_reset(s_);
        sqlite3_clear_bindings(s_);
    }
    std::string text(int col) {
        auto p = reinterpret_cast<const char*>(sqlite3_column_text(s_, col));
        return p ? std::string(p, static_cast<std::size_t>(sqlite3_column_bytes(s_, col))) : std::string();
    }
    int64_t int64(int col) { return sqlite3_column_int64(s_, col); }

private:
    [[noreturn]] void fail() { throw std::runtime_error(std::string("sqlite: ") + sqlite3_errmsg(db_)); }
    sqlite3* db_;
    sqlite3_stmt* s_ = nullptr;
};

// Rolls back unless commit() ran, so an exception never leaves a transaction open.
class Tx {
public:
    explicit Tx(sqlite3* db) : db_(db) { run("BEGIN IMMEDIATE"); }
    ~Tx() {
        if (!done_) sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr);
    }
    void commit() {
        run("COMMIT");
        done_ = true;
    }

private:
    void run(const char* sql) {
        if (sqlite3_exec(db_, sql, nullptr, nullptr, nullptr) != SQLITE_OK)
            throw std::runtime_error(std::string("sqlite: ") + sqlite3_errmsg(db_));
    }
    sqlite3* db_;
    bool done_ = false;
};

}  // namespace

Storage::Storage(const std::string& path) {
    if (sqlite3_open_v2(path.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX, nullptr) !=
        SQLITE_OK) {
        std::string msg = db_ ? sqlite3_errmsg(db_) : "out of memory";
        sqlite3_close(db_);
        throw std::runtime_error("cannot open " + path + ": " + msg);
    }
    sqlite3_busy_timeout(db_, 5000);
    try {
        exec("PRAGMA journal_mode=WAL");
        exec("PRAGMA synchronous=NORMAL");
        migrate();
    } catch (...) {
        sqlite3_close(db_);
        throw;
    }
}

Storage::~Storage() { sqlite3_close(db_); }

void Storage::exec(const char* sql) {
    char* err = nullptr;
    if (sqlite3_exec(db_, sql, nullptr, nullptr, &err) != SQLITE_OK) {
        std::string msg = err ? err : "unknown error";
        sqlite3_free(err);
        throw std::runtime_error("sqlite: " + msg);
    }
}

void Storage::migrate() {
    // Versioned, transactional migrations: append new steps, never edit old ones.
    static const char* steps[] = {
        "CREATE TABLE events(event_id TEXT PRIMARY KEY, payload TEXT NOT NULL,"
        " created_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);"
        "CREATE INDEX events_created ON events(created_at);"
        "CREATE TABLE checkpoints(source TEXT PRIMARY KEY, position TEXT NOT NULL);"
        "CREATE TABLE rejected(event_id TEXT PRIMARY KEY, payload TEXT NOT NULL,"
        " reason TEXT NOT NULL, rejected_at INTEGER NOT NULL);",
    };
    const int target = static_cast<int>(sizeof steps / sizeof *steps);
    Tx tx(db_);
    Stmt v(db_, "PRAGMA user_version");
    v.step();
    int version = static_cast<int>(v.int64(0));
    v.reset();
    if (version > target) throw std::runtime_error("database schema is newer than this agent (downgrade?)");
    for (int i = version; i < target; ++i) exec(steps[i]);
    exec(("PRAGMA user_version=" + std::to_string(target)).c_str());
    tx.commit();
}

void Storage::persist(const std::vector<Item>& events, const std::string& source, const std::string& position) {
    Tx tx(db_);
    Stmt ins(db_, "INSERT OR IGNORE INTO events(event_id, payload, created_at) VALUES(?,?,?)");
    int64_t now = static_cast<int64_t>(std::time(nullptr));
    for (const auto& e : events) {
        ins.bind(1, e.id).bind(2, e.payload).bind(3, now).step();
        ins.reset();
    }
    Stmt cp(db_, "INSERT INTO checkpoints(source, position) VALUES(?,?)"
                 " ON CONFLICT(source) DO UPDATE SET position=excluded.position");
    cp.bind(1, source).bind(2, position).step();
    tx.commit();
}

std::optional<std::string> Storage::checkpoint(const std::string& source) {
    Stmt s(db_, "SELECT position FROM checkpoints WHERE source=?");
    s.bind(1, source);
    if (!s.step()) return std::nullopt;
    return s.text(0);
}

std::vector<std::pair<std::string, std::string>> Storage::checkpoints() {
    Stmt s(db_, "SELECT source, position FROM checkpoints ORDER BY source");
    std::vector<std::pair<std::string, std::string>> out;
    while (s.step()) out.emplace_back(s.text(0), s.text(1));
    return out;
}

std::vector<Storage::Item> Storage::fetchBatch(int limit) {
    Stmt s(db_, "SELECT event_id, payload FROM events ORDER BY created_at, rowid LIMIT ?");
    s.bind(1, static_cast<int64_t>(limit));
    std::vector<Item> out;
    while (s.step()) out.push_back({s.text(0), s.text(1)});
    return out;
}

void Storage::remove(const std::vector<std::string>& ids) {
    if (ids.empty()) return;
    Tx tx(db_);
    Stmt d(db_, "DELETE FROM events WHERE event_id=?");
    for (const auto& id : ids) {
        d.bind(1, id).step();
        d.reset();
    }
    tx.commit();
}

void Storage::markAttempt(const std::vector<std::string>& ids) {
    if (ids.empty()) return;
    Tx tx(db_);
    Stmt u(db_, "UPDATE events SET attempts=attempts+1 WHERE event_id=?");
    for (const auto& id : ids) {
        u.bind(1, id).step();
        u.reset();
    }
    tx.commit();
}

void Storage::isolate(const std::string& id, const std::string& reason) {
    Tx tx(db_);
    Stmt m(db_, "INSERT OR REPLACE INTO rejected(event_id, payload, reason, rejected_at)"
                " SELECT event_id, payload, ?, ? FROM events WHERE event_id=?");
    m.bind(1, reason.substr(0, 500)).bind(2, static_cast<int64_t>(std::time(nullptr))).bind(3, id).step();
    Stmt d(db_, "DELETE FROM events WHERE event_id=?");
    d.bind(1, id).step();
    tx.commit();
}

Storage::Stats Storage::stats() {
    Stats st;
    Stmt s(db_, "SELECT COUNT(*), COALESCE(SUM(LENGTH(payload)),0), COALESCE(MIN(created_at),0) FROM events");
    s.step();
    st.pending = s.int64(0);
    st.bytes = s.int64(1);
    st.oldestCreatedAt = s.int64(2);
    Stmt r(db_, "SELECT COUNT(*) FROM rejected");
    r.step();
    st.rejected = r.int64(0);
    return st;
}

}  // namespace sshmon
