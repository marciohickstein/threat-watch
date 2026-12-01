#pragma once
#include <string>

namespace sshmon {

struct HttpResponse {
    long status = 0;      // 0 = network/TLS failure, see error
    std::string body;
    std::string error;
};

// HTTPS-only JSON client. Certificate and hostname are always verified; caFile REPLACES the system CA bundle (private PKI).
// One instance per thread.
class HttpClient {
public:
    HttpClient(std::string baseUrl, std::string caFile);
    ~HttpClient();
    HttpClient(const HttpClient&) = delete;
    HttpClient& operator=(const HttpClient&) = delete;
    HttpResponse postJson(const std::string& path, const std::string& body, const std::string& bearer);

private:
    std::string base_;
    std::string caFile_;
    void* curl_;
};

bool isRetryable(const HttpResponse& r);  // network errors, 408, 429, 5xx

}  // namespace sshmon
