#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <thread>

#include "sshmon/collector.hpp"
#include "sshmon/event.hpp"
#include "sshmon/log.hpp"
#include "sshmon/ssh_parser.hpp"

namespace sshmon {

FileCollector::~FileCollector() {
    if (fd_ >= 0) ::close(fd_);
}

std::string FileCollector::position() const {
    char buf[96];
    std::snprintf(buf, sizeof buf, "%" PRIu64 ":%" PRIu64 ":%" PRId64, static_cast<uint64_t>(dev_),
                  static_cast<uint64_t>(ino_), static_cast<int64_t>(offset_));
    return buf;
}

bool FileCollector::openFile(const std::string& path, off_t offset) {
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st{};
    ::fstat(fd, &st);
    if (offset < 0) offset = st.st_size;  // -1 = start at end
    if (offset > st.st_size) {
        ++gaps;
        log(Level::Warn, path + " is shorter than the checkpoint (truncated); reading from start");
        offset = 0;
    }
    ::lseek(fd, offset, SEEK_SET);
    if (fd_ >= 0) ::close(fd_);
    fd_ = fd;
    dev_ = st.st_dev;
    ino_ = st.st_ino;
    offset_ = offset;
    lineBytes_ = 0;
    pending_.clear();
    tail_.clear();
    return true;
}

void FileCollector::start(const std::optional<std::string>& checkpoint, bool backfill) {
    uint64_t dev = 0, ino = 0;
    int64_t off = 0;
    if (checkpoint && std::sscanf(checkpoint->c_str(), "%" SCNu64 ":%" SCNu64 ":%" SCNd64, &dev, &ino, &off) == 3) {
        struct stat st{};
        if (::stat(path_.c_str(), &st) == 0 && st.st_dev == dev && st.st_ino == ino) {
            if (openFile(path_, static_cast<off_t>(off))) return;
        }
        // Rotated while we were down: drain the old file (usually <path>.1) first, then switch.
        std::string rotated = path_ + ".1";
        if (::stat(rotated.c_str(), &st) == 0 && st.st_dev == dev && st.st_ino == ino &&
            openFile(rotated, static_cast<off_t>(off))) {
            log(Level::Info, "draining rotated " + rotated);
            return;
        }
        ++gaps;
        log(Level::Warn, "checkpoint file for " + path_ + " not found (rotated away); reading current file from start");
        if (openFile(path_, 0)) return;
    } else if (openFile(path_, backfill ? 0 : -1)) {
        return;
    }
    throw std::runtime_error("cannot open " + path_ + ": " + std::strerror(errno));
}

void FileCollector::checkRotation() {
    struct stat cur{}, now{};
    if (fd_ >= 0 && ::fstat(fd_, &cur) == 0 && cur.st_size < offset_ + lineBytes_) {
        ++gaps;
        log(Level::Warn, path_ + " truncated; reading from start");
        ::lseek(fd_, 0, SEEK_SET);
        offset_ = 0;
        lineBytes_ = 0;
        pending_.clear();
        tail_.clear();
        return;
    }
    // Called only at EOF of the current fd, so the old file is fully drained before switching.
    if (::stat(path_.c_str(), &now) == 0 && (now.st_ino != ino_ || now.st_dev != dev_)) {
        log(Level::Info, path_ + " rotated; switching to new file");
        openFile(path_, 0);
    }
}

std::vector<RawEntry> FileCollector::poll(int timeoutMs, std::size_t maxEntries) {
    std::vector<RawEntry> out;
    char buf[65536];
    for (int round = 0; round < 2 && out.empty(); ++round) {
        while (out.size() < maxEntries) {
            ssize_t n = ::read(fd_, buf, sizeof buf);
            if (n < 0) {
                if (errno == EINTR) continue;
                throw std::runtime_error("read " + path_ + ": " + std::strerror(errno));
            }
            if (n == 0) {
                ino_t before = ino_;
                checkRotation();
                if (ino_ != before) continue;
                break;
            }
            std::size_t start = 0;
            for (std::size_t i = 0; i < static_cast<std::size_t>(n); ++i) {
                if (buf[i] != '\n') continue;
                std::string line = pending_ + tail_;
                line.append(buf + start, i - start);
                tail_.clear();
                offset_ += lineBytes_ + static_cast<off_t>(i - start + 1);
                pending_.clear();
                lineBytes_ = 0;
                start = i + 1;
                if (raw_ && line.size() > kMaxMessageBytes + 256)
                    // The status sits after the request in nginx lines: keep head + tail, or a padded line hides it.
                    line = line.substr(0, kMaxMessageBytes + 256 - kRawTailBytes) + line.substr(line.size() - kRawTailBytes);
                // Keep one extra byte past the limit so the parser flags truncation.
                if (line.size() > kMaxMessageBytes + 256) line.resize(kMaxMessageBytes + 256);
                if (raw_) {
                    out.push_back({std::move(line), nowUs(), position()});
                    continue;
                }
                auto l = parseSyslogLine(line, nowUs());
                if (l && (l->ident == "sshd" || l->ident == "sshd-session"))
                    out.push_back({std::move(l->message), l->timestampUs, position()});
            }
            // Partial line: buffer it, but never more than the limit (the rest is dropped, line is truncated).
            std::size_t rest = static_cast<std::size_t>(n) - start;
            std::size_t room = kMaxMessageBytes + 256 > pending_.size() ? kMaxMessageBytes + 256 - pending_.size() : 0;
            pending_.append(buf + start, std::min(rest, room));
            if (raw_ && rest > room) {  // overflow of a long raw line: remember only its last kRawTailBytes
                tail_.append(buf + start + room, rest - room);
                if (tail_.size() > kRawTailBytes) tail_.erase(0, tail_.size() - kRawTailBytes);
            }
            lineBytes_ += static_cast<off_t>(rest);
        }
        if (out.empty() && round == 0) std::this_thread::sleep_for(std::chrono::milliseconds(timeoutMs));
    }
    return out;
}

std::unique_ptr<Collector> makeCollector(const Config& cfg) {
    if (cfg.source != "file") return std::make_unique<JournalCollector>();  // "auto": journald is on every target distro
    for (const auto& f : cfg.logFiles)
        if (::access(f.c_str(), F_OK) == 0) return std::make_unique<FileCollector>(f);
    throw std::runtime_error("none of logFiles exists");
}

}  // namespace sshmon
