#include <gtest/gtest.h>

#include <cstdlib>
#include <fstream>
#include <vector>

#include "sshmon/ssh_parser.hpp"

using namespace sshmon;

namespace {
SshEvent parse(const std::string& m) {
    auto ev = parseSshMessage(m, 1);
    EXPECT_TRUE(ev.has_value()) << m;
    return ev.value_or(SshEvent{});
}
}  // namespace

TEST(Parser, FailedPasswordValidUser) {
    auto e = parse("Failed password for root from 203.0.113.42 port 52341 ssh2");
    EXPECT_EQ(e.eventType, "authentication_failed");
    EXPECT_EQ(e.username, "root");
    EXPECT_EQ(e.method, "password");
    EXPECT_EQ(e.sourceIp, "203.0.113.42");
    EXPECT_EQ(e.sourcePort, 52341);
}

TEST(Parser, FailedForInvalidUser) {
    auto e = parse("Failed none for invalid user rabbitmq from 127.0.0.1 port 55640 ssh2");
    EXPECT_EQ(e.eventType, "authentication_failed");
    EXPECT_EQ(e.username, "rabbitmq");
    EXPECT_EQ(e.method, "none");
}

TEST(Parser, InvalidUser) {
    auto e = parse("Invalid user vw from 127.0.0.1 port 41042");
    EXPECT_EQ(e.eventType, "invalid_user");
    EXPECT_EQ(e.username, "vw");
    EXPECT_EQ(e.sourcePort, 41042);
}

TEST(Parser, AcceptedPublickeyIpv6WithFingerprint) {
    auto e = parse("Accepted publickey for deploy from 2001:db8::1 port 52341 ssh2: ED25519 SHA256:abc");
    EXPECT_EQ(e.eventType, "authentication_accepted");
    EXPECT_EQ(e.username, "deploy");
    EXPECT_EQ(e.method, "publickey");
    EXPECT_EQ(e.sourceIp, "2001:db8::1");
}

TEST(Parser, ConnectionClosedVariants) {
    auto a = parse("Connection closed by invalid user vw 127.0.0.1 port 41042 [preauth]");
    EXPECT_EQ(a.eventType, "connection_closed");
    EXPECT_EQ(a.username, "vw");
    auto b = parse("Connection closed by authenticating user root 127.0.0.1 port 44886 [preauth]");
    EXPECT_EQ(b.username, "root");
    auto c = parse("Connection closed by 10.0.0.5 port 22 [preauth]");
    EXPECT_EQ(c.eventType, "connection_closed");
    EXPECT_FALSE(c.username.has_value());
    EXPECT_EQ(c.sourceIp, "10.0.0.5");
    auto d = parse("Disconnected from user deploy 2001:db8::1 port 52341");
    EXPECT_EQ(d.username, "deploy");
}

TEST(Parser, UsernameWithSpacesAndFakeEndpoint) {
    // Attacker-chosen username embedding a fake "from <ip> port"; the real endpoint is the last one.
    auto e = parse("Failed password for invalid user x from 1.1.1.1 port 1 from 203.0.113.9 port 4000 ssh2");
    EXPECT_EQ(e.sourceIp, "203.0.113.9");
    EXPECT_EQ(e.sourcePort, 4000);
    EXPECT_EQ(e.username, "x from 1.1.1.1 port 1");
}

TEST(Parser, ReceivedDisconnectIgnoresSpoofedReason) {
    auto e = parse("Received disconnect from 203.0.113.9 port 5000:11: bye 9.9.9.9 port 1");
    EXPECT_EQ(e.eventType, "connection_closed");
    EXPECT_EQ(e.sourceIp, "203.0.113.9");
    EXPECT_EQ(e.sourcePort, 5000);
}

TEST(Parser, InvalidIpBecomesUnknown) {
    EXPECT_EQ(parse("Failed password for root from 999.1.1.1 port 22 ssh2").eventType, "unknown");
    EXPECT_EQ(parse("Failed password for root from 1.2.3.4 port 99999 ssh2").eventType, "unknown");
}

TEST(Parser, UnknownCarriesNoRawData) {
    auto e = parse("error: kex_exchange_identification: read: Connection reset by peer");
    EXPECT_EQ(e.eventType, "unknown");
    EXPECT_FALSE(e.sourceIp || e.username || e.method || e.reason);
}

TEST(Parser, ScannerLinesKeepEndpoint) {
    // The client's offer after ':' is attacker text; the endpoint before it is written by sshd.
    auto a = parse("Unable to negotiate with 203.0.113.42 port 52341: no matching key exchange method found. "
                   "Their offer: diffie-hellman-group1-sha1 from 9.9.9.9 port 1 [preauth]");
    EXPECT_EQ(a.eventType, "unknown");
    EXPECT_EQ(a.sourceIp, "203.0.113.42");
    EXPECT_EQ(a.sourcePort, 52341);
    EXPECT_EQ(a.reason, "kex_negotiation_failed");
    auto b = parse("banner exchange: Connection from 2001:db8::7 port 54796: invalid format");
    EXPECT_EQ(b.sourceIp, "2001:db8::7");
    EXPECT_EQ(b.sourcePort, 54796);
    EXPECT_EQ(b.reason, "invalid_banner");
    auto c = parse("Timeout before authentication for connection from 127.0.0.1 to 127.0.0.1, pid = 3093672");
    EXPECT_EQ(c.sourceIp, "127.0.0.1");
    EXPECT_FALSE(c.sourcePort);
    EXPECT_EQ(c.reason, "auth_timeout");
    auto d = parse("Did not receive identification string from 198.51.100.3 port 40000");
    EXPECT_EQ(d.sourceIp, "198.51.100.3");
    EXPECT_EQ(d.reason, "no_identification");
    EXPECT_FALSE(parse("Unable to negotiate with notanip port 1: x").sourceIp);
    auto f = parse("error: Protocol major versions differ: 2 vs. 1");
    EXPECT_EQ(f.reason, "protocol_mismatch");
    EXPECT_FALSE(f.sourceIp);
}

TEST(Parser, PamNoiseIgnored) {
    EXPECT_FALSE(parseSshMessage("pam_unix(sshd:auth): check pass; user unknown", 1));
    EXPECT_FALSE(parseSshMessage("syslogin_perform_logout: logout() returned an error", 1));
}

TEST(Parser, OversizedMessageTruncated) {
    std::string big = "Invalid user " + std::string(20000, 'a') + " from 1.2.3.4 port 1";
    auto e = parse(big);
    EXPECT_TRUE(e.truncated);
    EXPECT_EQ(e.eventType, "unknown");
}

TEST(Parser, EmptyAndGarbage) {
    EXPECT_EQ(parse("").eventType, "unknown");
    EXPECT_EQ(parse("Failed  for  from  port ").eventType, "unknown");
    EXPECT_EQ(parse(std::string("Invalid user \0\xff from 1.2.3.4 port 1", 35)).eventType, "invalid_user");
}

TEST(Syslog, Rfc3339WithOffset) {
    auto l = parseSyslogLine("2026-11-29T00:10:23.776555-03:00 host1 sshd-session[3048172]: Invalid user vw from 127.0.0.1 port 41042", 0);
    ASSERT_TRUE(l);
    EXPECT_EQ(l->ident, "sshd-session");
    EXPECT_EQ(l->message, "Invalid user vw from 127.0.0.1 port 41042");
    EXPECT_EQ(l->timestampUs, int64_t(1795921823) * 1000000 + 776555);  // 03:10:23Z
}

TEST(Syslog, ClassicFormatInfersYear) {
    setenv("TZ", "UTC", 1);
    tzset();
    // now = 2026-01-02T00:00:00Z; "Dec 31" must resolve to 2025.
    int64_t now = int64_t(1767312000) * 1000000;
    auto l = parseSyslogLine("Dec 31 23:00:00 host1 sshd[1]: Connection closed by 1.2.3.4 port 1", now);
    ASSERT_TRUE(l);
    EXPECT_EQ(l->ident, "sshd");
    EXPECT_EQ(l->timestampUs, int64_t(1767222000) * 1000000);
}

TEST(Syslog, RejectsMalformed) {
    EXPECT_FALSE(parseSyslogLine("", 0));
    EXPECT_FALSE(parseSyslogLine("garbage line", 0));
    EXPECT_FALSE(parseSyslogLine("2026-13-99Tzz host x: y", 0));
}

TEST(Fixture, AuthLogProducesExpectedTypes) {
    std::ifstream in(SSHMON_FIXTURES "/auth.log");
    ASSERT_TRUE(in);
    std::vector<std::string> types;
    for (std::string line; std::getline(in, line);) {
        auto l = parseSyslogLine(line, int64_t(1796000000) * 1000000);
        ASSERT_TRUE(l) << line;
        if (l->ident != "sshd" && l->ident != "sshd-session") continue;
        if (auto e = parseSshMessage(l->message, l->timestampUs)) types.push_back(e->eventType);
    }
    std::vector<std::string> expected = {"invalid_user", "authentication_failed", "connection_closed",
                                         "authentication_accepted", "connection_closed", "authentication_failed",
                                         "unknown", "authentication_failed"};
    EXPECT_EQ(types, expected);
}
