#include <gtest/gtest.h>
#include <unistd.h>

#include <cstdio>
#include <fstream>

#include "sshmon/collector.hpp"
#include "sshmon/ssh_parser.hpp"

using namespace sshmon;

namespace {
const char* kLine = "2026-11-29T00:10:23.000000-03:00 h sshd[1]: Invalid user u%d from 1.2.3.4 port 22\n";

struct TmpLog {
    std::string dir, path;
    TmpLog() {
        char tmpl[] = "/tmp/sshmon-log-XXXXXX";
        dir = ::mkdtemp(tmpl);
        path = dir + "/auth.log";
        std::ofstream(path).close();
    }
    void append(int n, int from = 0) {
        std::FILE* f = std::fopen(path.c_str(), "a");
        for (int i = from; i < from + n; ++i) std::fprintf(f, kLine, i);
        std::fclose(f);
    }
};

std::size_t drain(Collector& c) { return c.poll(10, 1000).size(); }
}  // namespace

TEST(FileCollector, StartsAtEndThenFollows) {
    TmpLog log;
    log.append(3);
    FileCollector c(log.path);
    c.start(std::nullopt, false);
    EXPECT_EQ(drain(c), 0u);
    log.append(2);
    auto e = c.poll(10, 100);
    ASSERT_EQ(e.size(), 2u);
    EXPECT_EQ(e[0].message, "Invalid user u0 from 1.2.3.4 port 22");
}

TEST(FileCollector, ResumesFromCheckpointWithoutDuplicates) {
    TmpLog log;
    log.append(3);
    std::string pos;
    {
        FileCollector c(log.path);
        c.start(std::nullopt, true);
        auto e = c.poll(10, 100);
        ASSERT_EQ(e.size(), 3u);
        pos = e.back().position;
    }
    log.append(1, 3);
    FileCollector c(log.path);
    c.start(pos, false);
    auto e = c.poll(10, 100);
    ASSERT_EQ(e.size(), 1u);
    EXPECT_EQ(e[0].message, "Invalid user u3 from 1.2.3.4 port 22");
    EXPECT_EQ(c.gaps, 0u);
}

TEST(FileCollector, PartialLineWaitsForNewline) {
    TmpLog log;
    FileCollector c(log.path);
    c.start(std::nullopt, false);
    { std::ofstream(log.path, std::ios::app) << "2026-11-29T00:10:23Z h sshd[1]: Invalid user x from 1.2.3.4"; }
    EXPECT_EQ(drain(c), 0u);
    { std::ofstream(log.path, std::ios::app) << " port 22\n"; }
    auto e = c.poll(10, 100);
    ASSERT_EQ(e.size(), 1u);
    EXPECT_EQ(e[0].message, "Invalid user x from 1.2.3.4 port 22");
}

TEST(FileCollector, FollowsRotationAndDrainsOldFile) {
    TmpLog log;
    FileCollector c(log.path);
    c.start(std::nullopt, false);
    log.append(2);
    ASSERT_EQ(std::rename(log.path.c_str(), (log.path + ".1").c_str()), 0);
    log.append(3, 10);  // creates the new auth.log
    EXPECT_EQ(drain(c), 5u);
}

TEST(FileCollector, RotatedWhileStoppedDrainsDotOne) {
    TmpLog log;
    log.append(2);
    std::string pos;
    {
        FileCollector c(log.path);
        c.start(std::nullopt, true);
        auto e = c.poll(10, 1);
        pos = e.at(0).position;  // simulate a crash after persisting only the first line
    }
    std::rename(log.path.c_str(), (log.path + ".1").c_str());
    log.append(1, 5);
    FileCollector c(log.path);
    c.start(pos, false);
    EXPECT_EQ(drain(c), 2u);  // 1 left in .1 + 1 in new file
    EXPECT_EQ(c.gaps, 0u);
}

TEST(FileCollector, TruncationIsDetectedAsGap) {
    TmpLog log;
    log.append(3);
    FileCollector c(log.path);
    c.start(std::nullopt, false);
    std::ofstream(log.path, std::ios::trunc).close();
    log.append(1);
    EXPECT_EQ(drain(c), 1u);
    EXPECT_EQ(c.gaps, 1u);
}

TEST(FileCollector, OversizedLineIsCappedAndOffsetStaysExact) {
    TmpLog log;
    FileCollector c(log.path);
    c.start(std::nullopt, false);
    {
        std::ofstream f(log.path, std::ios::app);
        f << "2026-11-29T00:10:23Z h sshd[1]: " << std::string(200000, 'A') << "\n";
    }
    log.append(1);
    auto e = c.poll(10, 100);
    ASSERT_EQ(e.size(), 2u);
    EXPECT_GT(e[0].message.size(), kMaxMessageBytes);  // parser will flag truncation
    EXPECT_LT(e[0].message.size(), 20000u);
    // Resume from the last position must yield nothing new (offset counted all dropped bytes).
    FileCollector c2(log.path);
    c2.start(e.back().position, false);
    EXPECT_EQ(drain(c2), 0u);
}

TEST(FileCollector, RawModeReturnsEveryLine) {
    TmpLog log;
    FileCollector c(log.path, true);
    c.start(std::nullopt, false);
    std::ofstream(log.path, std::ios::app) << "1.2.3.4 - - [x] \"GET / HTTP/1.1\" 200 0\nnot syslog either\n";
    auto e = c.poll(10, 100);
    ASSERT_EQ(e.size(), 2u);
    EXPECT_EQ(e[1].message, "not syslog either");
}

TEST(FileCollector, RawModeKeepsTailOfLongLines) {
    TmpLog log;
    FileCollector c(log.path, true);
    c.start(std::nullopt, false);
    std::string pad(40000, 'a');  // longer than the cap, split across reads
    std::ofstream(log.path, std::ios::app) << "head " << pad << " 404 end\n";
    auto e = c.poll(10, 100);
    ASSERT_EQ(e.size(), 1u);
    EXPECT_EQ(e[0].message.rfind("head ", 0), 0u);
    EXPECT_EQ(e[0].message.substr(e[0].message.size() - 8), " 404 end");
}
