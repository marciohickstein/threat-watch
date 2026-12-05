#include "sshmon/agent_service.hpp"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <exception>
#include <nlohmann/json.hpp>
#include <random>
#include <thread>
#include <vector>

#include "sshmon/collector.hpp"
#include "sshmon/event.hpp"
#include "sshmon/http_transport.hpp"
#include "sshmon/log.hpp"
#include "sshmon/nginx_parser.hpp"
#include "sshmon/storage.hpp"

namespace sshmon {
namespace {
const char* kStates[] = {"starting", "healthy", "degraded", "error"};  // degraded = queue full, collection paused
enum { kStarting, kRunning, kPaused, kError };
constexpr int kUnknownPerMinute = 60;

int64_t backoffMs(int failures) {
    static thread_local std::mt19937 rng{std::random_device{}()};
    int64_t base = std::min<int64_t>(300000, 1000LL << std::min(failures, 9));
    return std::uniform_int_distribution<int64_t>(base / 2, base * 3 / 2)(rng);  // jitter
}
}  // namespace

AgentService::AgentService(Config cfg, Credential cred)
    : cfg_(std::move(cfg)), cred_(std::move(cred)), startedUs_(nowUs()) {}

void AgentService::stop() {
    {
        std::lock_guard<std::mutex> lock(mu_);
        stopping_ = true;
    }
    cv_.notify_all();
}

bool AgentService::waitFor(int64_t ms) {
    std::unique_lock<std::mutex> lock(mu_);
    return !cv_.wait_for(lock, std::chrono::milliseconds(ms), [&] { return stopping_.load(); });
}

void AgentService::run() {
    log(Level::Info, "ssh-monitor-agent " SSHMON_VERSION " starting, agent " + cred_.agentId);
    Storage{cfg_.dbPath};  // run WAL switch + migrations once, before two connections race for the lock
    std::vector<std::thread> threads;
    slots_.emplace_back();
    int64_t windowStart = 0, unknownInWindow = 0;
    threads.emplace_back([this, &windowStart, &unknownInWindow, &slot = slots_.back()] {
        collectLoop([this] { return makeCollector(cfg_); },
                    [&](const RawEntry& e) -> std::optional<Storage::Item> {
                        auto ev = parseSshMessage(e.message, e.timestampUs);
                        if (!ev) return std::nullopt;
                        if (ev->eventType == "unknown") {
                            if (e.timestampUs - windowStart > 60000000) windowStart = e.timestampUs, unknownInWindow = 0;
                            if (++unknownInWindow > kUnknownPerMinute) {
                                ++unknownDropped_;  // counted and reported in the heartbeat
                                return std::nullopt;
                            }
                        }
                        std::string id = newUuidV4();
                        return Storage::Item{id, toPayload(*ev, id)};
                    },
                    slot);
    });
    // shortcut: every HTTP request becomes an event and shares the SSH queue; a big HTTP backlog pauses SSH
    // collection too (maxQueueBytes). Aggregate or sample here if access logs get busy.
    for (const auto& path : cfg_.nginxAccessLogs) {
        slots_.emplace_back();
        threads.emplace_back([this, path, &slot = slots_.back()] {
            collectLoop([path] { return std::make_unique<FileCollector>(path, true); },
                        [](const RawEntry& e) -> std::optional<Storage::Item> {
                            auto ev = parseNginxLine(e.message);
                            if (!ev) return std::nullopt;
                            std::string id = newUuidV4();
                            return Storage::Item{id, toPayload(*ev, id)};
                        },
                        slot);
        });
    }
    threads.emplace_back([this] { transportLoop(); });
    for (auto& t : threads) t.join();
    log(Level::Info, "stopped");
}

void AgentService::collectLoop(const MakeCollector& make, const ToItem& toItem, Slot& slot) {
    std::unique_ptr<Storage> db;
    std::unique_ptr<Collector> col;
    int64_t lastFullCheck = 0;
    bool full = false;
    while (!stopping_) {
        try {
            if (!col) {
                db = std::make_unique<Storage>(cfg_.dbPath);
                col = make();
                col->start(db->checkpoint(col->source()), cfg_.backfill);
                log(Level::Info, "collecting from " + col->source());
                slot.state = kRunning;
            }
            int64_t now = nowUs();
            if (now - lastFullCheck > 5000000) {
                lastFullCheck = now;
                auto st = db->stats();
                bool wasFull = full;
                full = st.bytes >= cfg_.maxQueueBytes ||
                       (st.oldestCreatedAt && std::time(nullptr) - st.oldestCreatedAt > cfg_.maxQueueAgeSec);
                if (full != wasFull)
                    log(full ? Level::Error : Level::Info,
                        col->source() + (full ? ": queue limit reached: collection paused (nothing is discarded; source retention applies)"
                                              : ": queue below limit: collection resumed"));
                slot.state = full ? kPaused : kRunning;
            }
            if (full) {
                waitFor(5000);
                continue;
            }
            slot.gaps = col->gaps.load();
            auto entries = col->poll(1000, static_cast<std::size_t>(cfg_.batchSize) * 5);
            if (entries.empty()) continue;
            std::vector<Storage::Item> items;
            for (const auto& e : entries)
                if (auto it = toItem(e)) items.push_back(std::move(*it));
            // The collector already moved past these entries: retry the write until it succeeds
            // (e.g. disk full). On shutdown the checkpoint was not advanced, so they are re-read.
            for (int failures = 0; !stopping_; ++failures) {
                try {
                    db->persist(items, col->source(), col->position());
                    break;
                } catch (const std::exception& ex) {
                    ++errors_;
                    slot.state = kError;
                    logLimited(Level::Error, "persist", 60, std::string("cannot persist events: ") + ex.what());
                    waitFor(backoffMs(failures));
                }
            }
            slot.state = kRunning;
            if (!items.empty()) lastEventUs_ = nowUs();
        } catch (const std::exception& ex) {
            ++errors_;
            slot.state = kError;
            logLimited(Level::Error, "collector", 60, std::string("collector error: ") + ex.what());
            col.reset();  // restart from the persisted checkpoint
            waitFor(10000);
        }
    }
}

void AgentService::sendHeartbeat(HttpClient& http, Storage& db) {
    auto st = db.stats();
    // Worst state and total gaps over all loops: one healthy loop must not hide a failing one.
    int state = kStarting;
    uint64_t gaps = 0;
    for (const auto& sl : slots_) state = std::max(state, sl.state.load()), gaps += sl.gaps.load();
    nlohmann::json hb = {{"version", SSHMON_VERSION},
                         {"uptime", (nowUs() - startedUs_) / 1000000},
                         {"pendingEvents", st.pending},
                         {"queueBytes", st.bytes},
                         {"rejectedEvents", st.rejected},
                         {"lastSend", lastSendUs_ ? nlohmann::json(isoUtc(lastSendUs_)) : nlohmann::json(nullptr)},
                         {"lastEvent", lastEventUs_ ? nlohmann::json(isoUtc(lastEventUs_)) : nlohmann::json(nullptr)},
                         {"errors", errors_.load()},
                         {"unknownDropped", unknownDropped_.load()},
                         {"gaps", gaps},
                         {"collectorStatus", kStates[state]}};
    auto r = http.postJson("/api/v1/agents/heartbeat", hb.dump(), cred_.secret);
    if (r.status < 200 || r.status >= 300)
        logLimited(Level::Warn, "heartbeat", 300, "heartbeat failed: " + (r.status ? "HTTP " + std::to_string(r.status) : r.error));
}

void AgentService::transportLoop() {
    std::unique_ptr<Storage> db;
    std::unique_ptr<HttpClient> http;
    int64_t nextHeartbeat = 0;
    int failures = 0;
    int batch = cfg_.batchSize;
    while (!stopping_) {
        try {
            if (!db) db = std::make_unique<Storage>(cfg_.dbPath);
            if (!http) http = std::make_unique<HttpClient>(cred_.apiUrl, cfg_.caFile);
            if (nowUs() >= nextHeartbeat) {
                sendHeartbeat(*http, *db);
                nextHeartbeat = nowUs() + int64_t(cfg_.heartbeatIntervalSec) * 1000000;
            }
            auto items = db->fetchBatch(batch);
            if (items.empty()) {
                waitFor(int64_t(cfg_.sendIntervalSec) * 1000);
                continue;
            }
            // Payloads are already JSON: concatenate instead of re-parsing.
            std::string body = "{\"events\":[";
            for (std::size_t i = 0; i < items.size(); ++i) body += (i ? "," : "") + items[i].payload;
            body += "]}";
            std::vector<std::string> ids;
            for (const auto& it : items) ids.push_back(it.id);
            db->markAttempt(ids);  // no transaction is held during the HTTP call

            auto r = http->postJson("/api/v1/events/batch", body, cred_.secret);
            if (r.status == 401 || r.status == 403) {
                if (!authFailed_.exchange(true))
                    log(Level::Error, "API rejected the agent credential (HTTP " + std::to_string(r.status) +
                                          "): re-register or renew the credential");
                ++errors_;
                waitFor(300000);
                continue;
            }
            authFailed_ = false;
            if (isRetryable(r)) {
                ++errors_;
                logLimited(Level::Warn, "send", 60,
                           "send failed (" + (r.status ? "HTTP " + std::to_string(r.status) : r.error) + "), retrying");
                waitFor(backoffMs(failures++));
                continue;
            }
            if (r.status != 400 && r.status != 413 && r.status != 422 && (r.status < 200 || r.status >= 300)) {
                // 404/405/...: wrong URL or API version. A config problem, not bad events: keep the queue.
                ++errors_;
                logLimited(Level::Error, "send-config", 300,
                           "API answered HTTP " + std::to_string(r.status) + " to the batch endpoint: check apiUrl");
                waitFor(300000);
                continue;
            }
            if (r.status < 200 || r.status >= 300) {
                // Payload-level rejection: bisect down to the offending event and isolate it.
                ++errors_;
                if (items.size() > 1) {
                    batch = std::max<int>(1, static_cast<int>(items.size()) / 2);
                } else {
                    db->isolate(items[0].id, "HTTP " + std::to_string(r.status));
                    log(Level::Error, "event " + items[0].id + " isolated after HTTP " + std::to_string(r.status));
                }
                continue;
            }
            auto j = nlohmann::json::parse(r.body, nullptr, false);
            if (j.is_discarded() || !j.contains("acceptedIds") || !j["acceptedIds"].is_array()) {
                ++errors_;
                logLimited(Level::Warn, "send-body", 60, "invalid batch response from API, retrying");
                waitFor(backoffMs(failures++));
                continue;
            }
            std::vector<std::string> accepted;
            for (const auto& id : j["acceptedIds"])
                if (id.is_string() && std::find(ids.begin(), ids.end(), id.get<std::string>()) != ids.end())
                    accepted.push_back(id.get<std::string>());
            db->remove(accepted);
            if (j.contains("rejectedIds") && j["rejectedIds"].is_array()) {
                for (const auto& rej : j["rejectedIds"]) {
                    std::string id = rej.is_string()  ? rej.get<std::string>()
                                     : !rej.is_object() ? ""
                                     : rej.contains("eventId") ? rej.value("eventId", "")
                                                               : rej.value("id", "");  // pre-spec servers
                    std::string reason = rej.is_object() ? rej.value("reason", "rejected") : "rejected";
                    if (std::find(ids.begin(), ids.end(), id) == ids.end()) continue;
                    db->isolate(id, reason);
                    logLimited(Level::Warn, "rejected", 60, "API rejected event " + id + ": " + reason);
                }
            }
            failures = 0;
            batch = cfg_.batchSize;
            lastSendUs_ = nowUs();
            // A full batch with progress means a backlog: send the next one right away.
            if (accepted.empty() || static_cast<int>(items.size()) < cfg_.batchSize)
                waitFor(int64_t(cfg_.sendIntervalSec) * 1000);
        } catch (const std::exception& ex) {
            ++errors_;
            logLimited(Level::Error, "transport", 60, std::string("transport error: ") + ex.what());
            db.reset();
            waitFor(backoffMs(failures++));
        }
    }
}

}  // namespace sshmon
