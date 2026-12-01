#include "sshmon/ssh_parser.hpp"

#include <arpa/inet.h>

#include <cctype>
#include <cstdio>
#include <cstring>
#include <ctime>

namespace sshmon {
namespace {

constexpr auto npos = std::string_view::npos;

bool startsWith(std::string_view s, std::string_view p) { return s.substr(0, p.size()) == p; }

bool consume(std::string_view& s, std::string_view p) {
    if (!startsWith(s, p)) return false;
    s.remove_prefix(p.size());
    return true;
}

bool consumeSuffix(std::string_view& s, std::string_view p) {
    if (s.size() < p.size() || s.substr(s.size() - p.size()) != p) return false;
    s.remove_suffix(p.size());
    return true;
}

bool isDigit(char c) { return std::isdigit(static_cast<unsigned char>(c)) != 0; }

std::optional<int> parsePort(std::string_view s) {
    if (s.empty() || s.size() > 5) return std::nullopt;
    int v = 0;
    for (char c : s) {
        if (!isDigit(c)) return std::nullopt;
        v = v * 10 + (c - '0');
    }
    if (v > 65535) return std::nullopt;
    return v;
}

// Parses "<head> <ip> port <n>[ ssh2][: ...| [preauth]]" anchored on the LAST " port ":
// the username inside <head> is attacker-controlled and may contain spaces, the tail is written by sshd.
std::optional<std::string_view> takeEndpoint(std::string_view s, SshEvent& ev) {
    auto p = s.rfind(" port ");
    if (p == npos) return std::nullopt;
    auto tail = s.substr(p + 6);
    std::size_t n = 0;
    while (n < tail.size() && isDigit(tail[n])) ++n;
    auto port = parsePort(tail.substr(0, n));
    auto after = tail.substr(n);
    consume(after, " ssh2");
    if (!port || !(after.empty() || after == " [preauth]" || startsWith(after, ": "))) return std::nullopt;

    auto left = s.substr(0, p);
    auto sp = left.rfind(' ');
    std::string ip(sp == npos ? left : left.substr(sp + 1));
    if (!isValidIp(ip)) return std::nullopt;
    ev.sourceIp = ip;
    ev.sourcePort = *port;
    return sp == npos ? std::string_view{} : left.substr(0, sp);
}

void stripUserPrefix(std::string_view& h) {
    consume(h, "authenticating user ") || consume(h, "invalid user ") || consume(h, "user ");
}

void setUser(SshEvent& ev, std::string_view u) {
    if (!u.empty()) ev.username = std::string(u);
}

// Parses "<ip>[ port <n>]" from the LEFT, for lines whose tail (after ':') is client-controlled text.
bool takeLeadingEndpoint(std::string_view s, SshEvent& ev) {
    auto end = s.find_first_of(" ,");
    std::string ip(s.substr(0, end));
    if (!isValidIp(ip)) return false;
    ev.sourceIp = ip;
    auto rest = end == npos ? std::string_view{} : s.substr(end);
    if (consume(rest, " port ")) {
        std::size_t n = 0;
        while (n < rest.size() && isDigit(rest[n])) ++n;
        if (auto port = parsePort(rest.substr(0, n))) ev.sourcePort = *port;
    }
    return true;
}

// Scanner/bot indicators: no event type of their own, but the source endpoint is worth keeping.
void takeScannerEndpoint(std::string_view s, SshEvent& ev) {
    static const std::pair<std::string_view, const char*> kinds[] = {
        {"Unable to negotiate with ", "kex_negotiation_failed"},
        {"banner exchange: Connection from ", "invalid_banner"},
        {"Timeout before authentication for connection from ", "auth_timeout"},
        {"Did not receive identification string from ", "no_identification"},
        {"error: Protocol major versions differ", "protocol_mismatch"},  // SSHv1 probe; line has no IP
    };
    for (const auto& [prefix, reason] : kinds) {
        if (!consume(s, prefix)) continue;
        ev.reason = reason;
        SshEvent tmp;
        if (takeLeadingEndpoint(s, tmp)) ev.sourceIp = tmp.sourceIp, ev.sourcePort = tmp.sourcePort;
        return;
    }
}

bool parseInto(std::string_view s, SshEvent& ev) {
    bool accepted = startsWith(s, "Accepted ");
    if (consume(s, "Failed ") || consume(s, "Accepted ")) {
        auto f = s.find(" for ");
        if (f == npos || f == 0) return false;
        auto method = s.substr(0, f);
        auto rest = s.substr(f + 5);
        if (!accepted) consume(rest, "invalid user ");
        auto head = takeEndpoint(rest, ev);
        if (!head || !consumeSuffix(*head, " from")) return false;
        setUser(ev, *head);
        ev.method = std::string(method);
        ev.eventType = accepted ? "authentication_accepted" : "authentication_failed";
        return true;
    }
    if (consume(s, "Invalid user ")) {
        auto head = takeEndpoint(s, ev);
        if (!head || !consumeSuffix(*head, " from")) return false;
        setUser(ev, *head);
        ev.eventType = "invalid_user";
        return true;
    }
    if (consume(s, "Connection closed by ") || consume(s, "Connection reset by ") ||
        consume(s, "Disconnected from ")) {
        auto head = takeEndpoint(s, ev);
        if (!head) return false;
        stripUserPrefix(*head);
        setUser(ev, *head);
        ev.eventType = "connection_closed";
        return true;
    }
    if (consume(s, "Received disconnect from ")) {
        // Parsed left to right: the text after ':' is the client's (attacker-controlled) reason.
        if (!takeLeadingEndpoint(s, ev) || !ev.sourcePort) return false;
        ev.eventType = "connection_closed";
        return true;
    }
    return false;
}

std::optional<int64_t> parseRfc3339(const std::string& t) {
    int Y, M, D, h, m, s, n = 0;
    if (std::sscanf(t.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d%n", &Y, &M, &D, &h, &m, &s, &n) != 6) return std::nullopt;
    std::size_t i = static_cast<std::size_t>(n);
    int64_t frac = 0;
    int digits = 0;
    if (i < t.size() && t[i] == '.') {
        for (++i; i < t.size() && isDigit(t[i]); ++i)
            if (digits < 6) frac = frac * 10 + (t[i] - '0'), ++digits;
    }
    for (; digits < 6; ++digits) frac *= 10;
    int offset = 0;
    if (i < t.size() && t[i] == 'Z') {
        ++i;
    } else if (i < t.size() && (t[i] == '+' || t[i] == '-')) {
        int oh, om;
        if (std::sscanf(t.c_str() + i + 1, "%2d:%2d", &oh, &om) != 2) return std::nullopt;
        offset = (t[i] == '-' ? -1 : 1) * (oh * 3600 + om * 60);
        i += 6;
    } else {
        return std::nullopt;
    }
    if (i != t.size()) return std::nullopt;
    std::tm tm{};
    tm.tm_year = Y - 1900, tm.tm_mon = M - 1, tm.tm_mday = D, tm.tm_hour = h, tm.tm_min = m, tm.tm_sec = s;
    return (static_cast<int64_t>(timegm(&tm)) - offset) * 1000000 + frac;
}

std::optional<int64_t> parseClassic(std::string_view mon, std::string_view day, std::string_view hms, int64_t nowUs) {
    static const char* months = "JanFebMarAprMayJunJulAugSepOctNovDec";
    if (mon.size() != 3) return std::nullopt;
    const char* f = std::strstr(months, std::string(mon).c_str());
    int d, h, m, s;
    if (!f || (f - months) % 3 != 0) return std::nullopt;
    if (std::sscanf(std::string(day).c_str(), "%d", &d) != 1 ||
        std::sscanf(std::string(hms).c_str(), "%2d:%2d:%2d", &h, &m, &s) != 3)
        return std::nullopt;
    std::time_t now = static_cast<std::time_t>(nowUs / 1000000);
    std::tm local{};
    localtime_r(&now, &local);
    // The classic format has no year: assume the current one, or last year if that lands > 1 day in the future.
    for (int year : {local.tm_year, local.tm_year - 1}) {
        std::tm tm{};
        tm.tm_year = year, tm.tm_mon = static_cast<int>((f - months) / 3), tm.tm_mday = d;
        tm.tm_hour = h, tm.tm_min = m, tm.tm_sec = s, tm.tm_isdst = -1;
        std::time_t t = std::mktime(&tm);
        if (t <= now + 86400) return static_cast<int64_t>(t) * 1000000;
    }
    return std::nullopt;
}

std::string_view nextToken(std::string_view& s) {
    while (!s.empty() && s.front() == ' ') s.remove_prefix(1);
    auto sp = s.find(' ');
    auto tok = s.substr(0, sp);
    s.remove_prefix(sp == npos ? s.size() : sp + 1);
    return tok;
}

}  // namespace

bool isValidIp(const std::string& ip) {
    unsigned char buf[sizeof(in6_addr)];
    return inet_pton(AF_INET, ip.c_str(), buf) == 1 || inet_pton(AF_INET6, ip.c_str(), buf) == 1;
}

std::optional<SshEvent> parseSshMessage(std::string_view message, int64_t timestampUs) {
    SshEvent ev;
    ev.timestampUs = timestampUs;
    if (message.size() > kMaxMessageBytes) {
        message = message.substr(0, kMaxMessageBytes);
        ev.truncated = true;
    }
    // Known noise: PAM duplicates sshd's own lines; the utmp logout warning fires on every logout.
    if (startsWith(message, "pam_") || startsWith(message, "PAM ") || startsWith(message, "syslogin_perform_logout:"))
        return std::nullopt;
    if (!parseInto(message, ev)) {
        // Unknown lines keep only type and time: raw log text is not sent by default.
        SshEvent unknown;
        unknown.eventType = "unknown";
        unknown.timestampUs = timestampUs;
        unknown.truncated = ev.truncated;
        takeScannerEndpoint(message, unknown);
        return unknown;
    }
    return ev;
}

std::optional<SyslogLine> parseSyslogLine(std::string_view line, int64_t nowUs) {
    SyslogLine out;
    auto first = nextToken(line);
    std::optional<int64_t> ts;
    if (!first.empty() && isDigit(first.front())) {
        ts = parseRfc3339(std::string(first));
    } else {
        auto day = nextToken(line);
        auto hms = nextToken(line);
        ts = parseClassic(first, day, hms, nowUs);
    }
    if (!ts) return std::nullopt;
    nextToken(line);  // hostname
    auto colon = line.find(": ");
    if (colon == npos) return std::nullopt;
    auto ident = line.substr(0, colon);
    ident = ident.substr(0, ident.find('['));
    out.timestampUs = *ts;
    out.ident = std::string(ident);
    out.message = std::string(line.substr(colon + 2));
    return out;
}

}  // namespace sshmon
