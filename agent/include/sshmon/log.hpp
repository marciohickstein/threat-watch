#pragma once
#include <string>

namespace sshmon {

// Values are syslog priorities; the "<N>" prefix lets journald store the level.
enum class Level { Error = 3, Warn = 4, Info = 6, Debug = 7 };

void setLogLevel(Level level);
bool parseLogLevel(const std::string& name, Level& out);
void log(Level level, const std::string& msg);
// Logs `msg` at most once per `seconds` for the same key (repeated failures).
void logLimited(Level level, const std::string& key, int seconds, const std::string& msg);

}  // namespace sshmon
