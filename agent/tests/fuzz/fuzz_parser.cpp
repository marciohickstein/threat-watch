#include <cstddef>
#include <cstdint>
#include <string_view>

#include "sshmon/ssh_parser.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::string_view s(reinterpret_cast<const char*>(data), size);
    sshmon::parseSshMessage(s, 0);
    sshmon::parseSyslogLine(s, 0);
    return 0;
}
