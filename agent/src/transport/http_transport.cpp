#include "sshmon/http_transport.hpp"

#include <curl/curl.h>

#include <stdexcept>

#include "sshmon/config.hpp"

namespace sshmon {
namespace {
constexpr std::size_t kMaxResponseBytes = 1024 * 1024;

size_t onBody(char* data, size_t size, size_t n, void* user) {
    auto* body = static_cast<std::string*>(user);
    if (body->size() + size * n > kMaxResponseBytes) return 0;  // aborts the transfer
    body->append(data, size * n);
    return size * n;
}
}  // namespace

HttpClient::HttpClient(std::string baseUrl, std::string caFile)
    : base_(std::move(baseUrl)), caFile_(std::move(caFile)), curl_(curl_easy_init()) {
    if (!isHttpsUrl(base_)) throw std::runtime_error("API URL must be https://");
    while (!base_.empty() && base_.back() == '/') base_.pop_back();
    if (!curl_) throw std::runtime_error("curl_easy_init failed");
}

HttpClient::~HttpClient() { curl_easy_cleanup(static_cast<CURL*>(curl_)); }

HttpResponse HttpClient::postJson(const std::string& path, const std::string& body, const std::string& bearer) {
    CURL* c = static_cast<CURL*>(curl_);
    curl_easy_reset(c);
    HttpResponse r;
    std::string url = base_ + path;
    std::string auth = "Authorization: Bearer " + bearer;
    curl_slist* headers = curl_slist_append(nullptr, "Content-Type: application/json");
    headers = curl_slist_append(headers, auth.c_str());

    curl_easy_setopt(c, CURLOPT_URL, url.c_str());
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "https");
#else
    curl_easy_setopt(c, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);
#endif
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L);
    if (!caFile_.empty()) curl_easy_setopt(c, CURLOPT_CAINFO, caFile_.c_str());
    curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 30L);
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(c, CURLOPT_POSTFIELDS, body.c_str());
    curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
    curl_easy_setopt(c, CURLOPT_USERAGENT, "ssh-monitor-agent/" SSHMON_VERSION);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, onBody);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &r.body);

    CURLcode rc = curl_easy_perform(c);
    if (rc == CURLE_OK) {
        curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &r.status);
    } else {
        r.error = curl_easy_strerror(rc);  // never includes headers, so the token stays out of logs
    }
    curl_slist_free_all(headers);
    return r;
}

bool isRetryable(const HttpResponse& r) { return r.status == 0 || r.status == 408 || r.status == 429 || r.status >= 500; }

}  // namespace sshmon
