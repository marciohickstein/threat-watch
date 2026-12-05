#include "sshmon/nginx_parser.hpp"

#include <cstring>
#include <ctime>

#include "sshmon/ssh_parser.hpp"

namespace sshmon {
namespace {
bool num(std::string_view s, std::size_t pos, std::size_t len, int& out) {
    if (pos + len > s.size()) return false;
    out = 0;
    for (std::size_t i = pos; i < pos + len; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
        out = out * 10 + (s[i] - '0');
    }
    return true;
}

// "10/Oct/2026:13:55:36 -0300" -> microseconds since epoch (UTC).
std::optional<int64_t> parseTime(std::string_view t) {
    static const char* kMonths = "JanFebMarAprMayJunJulAugSepOctNovDec";
    if (t.size() != 26 || t[2] != '/' || t[6] != '/' || t[11] != ':' || t[20] != ' ') return std::nullopt;
    const char* m = std::strstr(kMonths, std::string(t.substr(3, 3)).c_str());
    int d, y, H, M, S, zh, zm;
    if (!m || (m - kMonths) % 3 || !num(t, 0, 2, d) || !num(t, 7, 4, y) || !num(t, 12, 2, H) || !num(t, 15, 2, M) ||
        !num(t, 18, 2, S) || (t[21] != '+' && t[21] != '-') || !num(t, 22, 2, zh) || !num(t, 24, 2, zm))
        return std::nullopt;
    std::tm tm{};
    tm.tm_mday = d;
    tm.tm_mon = static_cast<int>((m - kMonths) / 3);
    tm.tm_year = y - 1900;
    tm.tm_hour = H;
    tm.tm_min = M;
    tm.tm_sec = S;
    int64_t offset = int64_t(zh) * 3600 + int64_t(zm) * 60;
    int64_t secs = int64_t(::timegm(&tm)) - (t[21] == '-' ? -offset : offset);
    return secs * 1000000;
}
}  // namespace

std::optional<HttpEvent> parseNginxLine(std::string_view line) {
    HttpEvent ev;
    auto sp = line.find(' ');
    if (sp == std::string_view::npos) return std::nullopt;
    ev.sourceIp = std::string(line.substr(0, sp));
    if (!isValidIp(ev.sourceIp)) return std::nullopt;

    // $remote_user is attacker-chosen (any Basic auth header) and may hold spaces and '[': anchor on the first
    // `] "` instead, which it cannot contain because nginx escapes '"' there, and take the fixed-width time before it.
    auto rb = line.find("] \"", sp);
    if (rb == std::string_view::npos || rb < sp + 27 || line[rb - 27] != '[') return std::nullopt;
    auto ts = parseTime(line.substr(rb - 26, 26));
    if (!ts) return std::nullopt;
    ev.timestampUs = *ts;

    // nginx escapes '"' inside $request as \x22, so the next quote closes it.
    auto rq = rb + 3, eq = line.find('"', rq);
    if (eq == std::string_view::npos || line.size() < eq + 5 || line[eq + 1] != ' ' ||
        !num(line, eq + 2, 3, ev.status) || (line.size() > eq + 5 && line[eq + 5] != ' '))
        return std::nullopt;

    auto req = line.substr(rq, eq - rq);
    auto s1 = req.find(' ');
    if (s1 != std::string_view::npos) {
        ev.method = std::string(req.substr(0, std::min<std::size_t>(s1, 16)));
        auto target = req.substr(s1 + 1);
        auto s2 = target.rfind(' ');
        if (s2 != std::string_view::npos) target = target.substr(0, s2);  // drop " HTTP/1.1"
        ev.path = std::string(target);
    } else if (req != "-") {
        ev.path = std::string(req);  // garbage request (e.g. TLS handshake on :80): keep it as the path
    }
    if (ev.path.size() > kMaxPathBytes) {
        ev.path.resize(kMaxPathBytes);
        ev.truncated = true;
    }
    return ev;
}

}  // namespace sshmon
