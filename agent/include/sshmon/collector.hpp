#pragma once
#include <sys/types.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "sshmon/config.hpp"

struct sd_journal;

namespace sshmon {

struct RawEntry {
    std::string message;    // sshd message text (after "sshd[pid]: ")
    int64_t timestampUs = 0;
    std::string position;   // checkpoint that resumes right AFTER this entry
};

class Collector {
public:
    virtual ~Collector() = default;
    virtual std::string source() const = 0;  // checkpoint key
    // Throws std::runtime_error when the source cannot be opened.
    virtual void start(const std::optional<std::string>& checkpoint, bool backfill) = 0;
    // Returns up to maxEntries sshd entries, waiting up to timeoutMs when none are available.
    virtual std::vector<RawEntry> poll(int timeoutMs, std::size_t maxEntries) = 0;
    // Position after the last line read, even if it was not an sshd line (lets the checkpoint advance).
    virtual std::string position() const = 0;
    std::atomic<uint64_t> gaps{0};  // detected losses: cursor not found, truncation, unreadable rotation
};

class JournalCollector : public Collector {
public:
    ~JournalCollector() override;
    std::string source() const override { return "journal"; }
    void start(const std::optional<std::string>& checkpoint, bool backfill) override;
    std::vector<RawEntry> poll(int timeoutMs, std::size_t maxEntries) override;
    std::string position() const override { return cursor_; }

private:
    bool readCurrent(RawEntry& out);
    sd_journal* j_ = nullptr;
    std::string cursor_;
    bool pendingCurrent_ = false;  // positioned on an entry not yet returned
};

class FileCollector : public Collector {
public:
    // raw: return every line as-is (nginx access.log) instead of only sshd syslog lines.
    explicit FileCollector(std::string path, bool raw = false) : path_(std::move(path)), raw_(raw) {}
    ~FileCollector() override;
    std::string source() const override { return "file:" + path_; }
    void start(const std::optional<std::string>& checkpoint, bool backfill) override;
    std::vector<RawEntry> poll(int timeoutMs, std::size_t maxEntries) override;
    std::string position() const override;

private:
    bool openFile(const std::string& path, off_t offset);
    void checkRotation();
    std::string path_;
    bool raw_;
    int fd_ = -1;
    dev_t dev_ = 0;
    ino_t ino_ = 0;
    off_t offset_ = 0;       // end of the last complete line consumed
    off_t lineBytes_ = 0;    // bytes of the current unterminated line already read (may exceed pending_)
    std::string pending_;    // first bytes of that line, capped
    std::string tail_;       // raw mode: last bytes of that line past the cap
    static constexpr std::size_t kRawTailBytes = 4096;
};

// "journal"/"auto" -> journald; "file" -> first existing entry of logFiles.
std::unique_ptr<Collector> makeCollector(const Config& cfg);

}  // namespace sshmon
