#include <gtest/gtest.h>

#include <fstream>
#include <string>

#include "sshmon/nginx_parser.hpp"

using namespace sshmon;

TEST(NginxParser, Combined) {
    auto e = parseNginxLine(
        R"(203.0.113.7 - - [05/Dec/2026:10:00:01 -0300] "GET /.env?x=1 HTTP/1.1" 404 153 "-" "curl/8.0")");
    ASSERT_TRUE(e);
    EXPECT_EQ(e->sourceIp, "203.0.113.7");
    EXPECT_EQ(e->method, "GET");
    EXPECT_EQ(e->path, "/.env?x=1");
    EXPECT_EQ(e->status, 404);
    EXPECT_EQ(e->timestampUs, int64_t(1796475601) * 1000000);  // 2026-12-05T13:00:01Z
    EXPECT_FALSE(e->truncated);
}

TEST(NginxParser, Ipv6AndPositiveOffset) {
    auto e = parseNginxLine(R"(2001:db8::1 - admin [05/Dec/2026:13:00:01 +0000] "POST /login HTTP/2.0" 401 0 "-" "-")");
    ASSERT_TRUE(e);
    EXPECT_EQ(e->sourceIp, "2001:db8::1");
    EXPECT_EQ(e->status, 401);
    EXPECT_EQ(e->timestampUs, int64_t(1796475601) * 1000000);
}

TEST(NginxParser, HostileRemoteUserCannotHideTheLine) {
    auto e = parseNginxLine(R"(1.2.3.4 - a [b ] c [05/Dec/2026:10:00:00 -0300] "GET / HTTP/1.1" 401 0 "-" "-")");
    ASSERT_TRUE(e);
    EXPECT_EQ(e->status, 401);
}

TEST(NginxParser, GarbageRequestKeepsStatus) {
    auto e = parseNginxLine(R"(198.51.100.9 - - [05/Dec/2026:10:00:03 -0300] "\x16\x03\x01" 400 157 "-" "-")");
    ASSERT_TRUE(e);
    EXPECT_EQ(e->method, "");
    EXPECT_EQ(e->path, R"(\x16\x03\x01)");
    EXPECT_EQ(e->status, 400);
    auto dash = parseNginxLine(R"(198.51.100.9 - - [05/Dec/2026:10:00:04 -0300] "-" 400 0 "-" "-")");
    ASSERT_TRUE(dash);
    EXPECT_EQ(dash->path, "");
}

TEST(NginxParser, LongPathIsTruncated) {
    std::string line = R"(1.2.3.4 - - [05/Dec/2026:10:00:00 -0300] "GET /)" + std::string(5000, 'a') +
                       R"( HTTP/1.1" 414 0 "-" "-")";
    auto e = parseNginxLine(line);
    ASSERT_TRUE(e);
    EXPECT_EQ(e->path.size(), kMaxPathBytes);
    EXPECT_TRUE(e->truncated);
}

TEST(NginxParser, RejectsOtherFormats) {
    EXPECT_FALSE(parseNginxLine("not an nginx line"));
    EXPECT_FALSE(parseNginxLine(R"(999.1.1.1 - - [05/Dec/2026:10:00:00 -0300] "GET / HTTP/1.1" 200 0 "-" "-")"));
    EXPECT_FALSE(parseNginxLine(R"(1.2.3.4 - - [05/Foo/2026:10:00:00 -0300] "GET / HTTP/1.1" 200 0 "-" "-")"));
    EXPECT_FALSE(parseNginxLine(R"(1.2.3.4 - - [05/Dec/2026:10:00:00 -0300] "GET / HTTP/1.1" 2000 0)"));
    EXPECT_FALSE(parseNginxLine(""));
}

TEST(NginxParser, Fixture) {
    std::ifstream in(SSHMON_FIXTURES "/nginx_access.log");
    int ok = 0;
    for (std::string l; std::getline(in, l);) ok += parseNginxLine(l).has_value();
    EXPECT_EQ(ok, 5);
}
