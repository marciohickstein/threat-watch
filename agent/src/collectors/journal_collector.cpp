#include <systemd/sd-journal.h>

#include <cstdlib>
#include <cstring>
#include <stdexcept>

#include "sshmon/collector.hpp"
#include "sshmon/log.hpp"

namespace sshmon {

namespace {
void check(int r, const char* what) {
    if (r < 0) throw std::runtime_error(std::string("journal ") + what + ": " + std::strerror(-r));
}
}  // namespace

JournalCollector::~JournalCollector() { sd_journal_close(j_); }

void JournalCollector::start(const std::optional<std::string>& checkpoint, bool backfill) {
    // Not SD_JOURNAL_SYSTEM: post-login sshd-session runs as the user and logs to user-<uid>.journal.
    check(sd_journal_open(&j_, SD_JOURNAL_LOCAL_ONLY), "open");
    // Same-field matches are OR'd, different fields AND'd, groups split by add_disjunction.
    // SYSLOG_IDENTIFIER is client-chosen (`logger -t sshd` forges it), so it is always ANDed with a
    // field journald sets itself: (ident AND unit) OR (ident AND exe).
    // - _SYSTEMD_UNIT: pre-auth lines; after login sshd-session moves to session-N.scope.
    // - _EXE: catches those post-login lines (disconnects); missing when the process exited too fast.
    using List = std::initializer_list<const char*>;
    const List idents = {"SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session", "SYSLOG_IDENTIFIER=sshd-auth"};
    const List units = {"_SYSTEMD_UNIT=ssh.service", "_SYSTEMD_UNIT=sshd.service"};
    const List exes = {"_EXE=/usr/sbin/sshd",
                       "_EXE=/usr/lib/openssh/sshd-session",      // Debian/Ubuntu
                       "_EXE=/usr/lib/openssh/sshd-auth",
                       "_EXE=/usr/libexec/openssh/sshd-session",  // RHEL
                       "_EXE=/usr/libexec/openssh/sshd-auth",
                       "_EXE=/usr/libexec/ssh/sshd-session",      // SUSE
                       "_EXE=/usr/libexec/ssh/sshd-auth"};
    for (const List* group : {&units, &exes}) {
        if (group == &exes) check(sd_journal_add_disjunction(j_), "disjunction");
        for (const char* m : idents) check(sd_journal_add_match(j_, m, 0), "match");
        for (const char* m : *group) check(sd_journal_add_match(j_, m, 0), "match");
    }

    if (checkpoint && sd_journal_seek_cursor(j_, checkpoint->c_str()) >= 0 && sd_journal_next(j_) > 0) {
        if (sd_journal_test_cursor(j_, checkpoint->c_str()) > 0) {
            cursor_ = *checkpoint;  // already persisted: resume after it
            return;
        }
        // Cursor's entry is gone (vacuum/rotation): we landed on the nearest later entry.
        ++gaps;
        log(Level::Warn, "journal cursor not found; resuming at nearest entry, older entries may be lost");
        pendingCurrent_ = true;
        return;
    }
    if (checkpoint) {
        ++gaps;
        log(Level::Warn, "journal cursor invalid; starting from the end");
    }
    if (backfill) {
        check(sd_journal_seek_head(j_), "seek_head");
    } else {
        check(sd_journal_seek_tail(j_), "seek_tail");
        sd_journal_previous(j_);  // stand on the last entry so next() yields only new ones
        char* c = nullptr;
        if (sd_journal_get_cursor(j_, &c) >= 0) {
            cursor_ = c;
            std::free(c);
        }
    }
}

bool JournalCollector::readCurrent(RawEntry& out) {
    char* c = nullptr;
    if (sd_journal_get_cursor(j_, &c) < 0) return false;
    cursor_ = c;
    std::free(c);
    const void* data = nullptr;
    size_t len = 0;
    uint64_t usec = 0;
    if (sd_journal_get_data(j_, "MESSAGE", &data, &len) < 0 || len < 8) return false;
    sd_journal_get_realtime_usec(j_, &usec);
    out.message.assign(static_cast<const char*>(data) + 8, len - 8);  // strip "MESSAGE="
    out.timestampUs = static_cast<int64_t>(usec);
    out.position = cursor_;
    return true;
}

std::vector<RawEntry> JournalCollector::poll(int timeoutMs, std::size_t maxEntries) {
    std::vector<RawEntry> out;
    for (int round = 0; round < 2 && out.empty(); ++round) {
        while (out.size() < maxEntries) {
            if (pendingCurrent_) {
                pendingCurrent_ = false;
            } else {
                int r = sd_journal_next(j_);
                check(r, "next");
                if (r == 0) break;
            }
            RawEntry e;
            if (readCurrent(e)) out.push_back(std::move(e));
        }
        // INVALIDATE (files rotated/added) needs no action: matches and position survive it.
        if (out.empty() && round == 0) check(sd_journal_wait(j_, static_cast<uint64_t>(timeoutMs) * 1000), "wait");
    }
    return out;
}

}  // namespace sshmon
