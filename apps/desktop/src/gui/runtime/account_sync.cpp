#include "runtime/account_sync.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <iterator>
#include <nlohmann/json.hpp>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

#include "common/private_file.h"
#include "network/https_request.h"
#include "rd_log.h"

namespace crossdesk {
namespace {

size_t CurlWriteCallback(char* ptr, size_t size, size_t nmemb, void* userdata) {
  const size_t total = size * nmemb;
  auto* output = static_cast<std::string*>(userdata);
  if (output->size() + total > 4 * 1024 * 1024) return 0;
  output->append(ptr, total);
  return total;
}

std::string CleanBaseUrl(std::string url) {
  while (!url.empty() && std::isspace(static_cast<unsigned char>(url.front())))
    url.erase(url.begin());
  while (!url.empty() && (std::isspace(static_cast<unsigned char>(url.back())) ||
                          url.back() == '/'))
    url.pop_back();
  return url;
}

#ifdef _WIN32
std::string ReadWindowsSystemHttpsProxy() {
  HKEY key = nullptr;
  if (RegOpenKeyExW(HKEY_CURRENT_USER,
                    L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                    0, KEY_READ, &key) != ERROR_SUCCESS) {
    return {};
  }
  DWORD enabled = 0;
  DWORD enabled_size = sizeof(enabled);
  std::string result;
  if (RegQueryValueExW(key, L"ProxyEnable", nullptr, nullptr,
                       reinterpret_cast<LPBYTE>(&enabled), &enabled_size) == ERROR_SUCCESS &&
      enabled == 1) {
    wchar_t wide_proxy[512]{};
    DWORD proxy_size = sizeof(wide_proxy) - sizeof(wchar_t);
    DWORD type = 0;
    if (RegQueryValueExW(key, L"ProxyServer", nullptr, &type,
                         reinterpret_cast<LPBYTE>(wide_proxy), &proxy_size) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ) && wide_proxy[0] != L'\0') {
      int utf8_len = WideCharToMultiByte(CP_UTF8, 0, wide_proxy, -1, nullptr, 0, nullptr, nullptr);
      if (utf8_len > 1) {
        std::string raw(static_cast<size_t>(utf8_len - 1), '\0');
        WideCharToMultiByte(CP_UTF8, 0, wide_proxy, -1, raw.data(), utf8_len - 1, nullptr, nullptr);
        // Handle either "host:port" or "http=...;https=host:port;..." formats.
        if (raw.find('=') != std::string::npos) {
          size_t pos = 0;
          std::string https_entry, http_entry;
          while (pos < raw.size()) {
            size_t next = raw.find(';', pos);
            std::string token = raw.substr(pos, next == std::string::npos ? next : next - pos);
            if (token.rfind("https=", 0) == 0) https_entry = token.substr(6);
            else if (token.rfind("http=", 0) == 0) http_entry = token.substr(5);
            if (next == std::string::npos) break;
            pos = next + 1;
          }
          raw = !https_entry.empty() ? https_entry : http_entry;
        }
        if (!raw.empty()) {
          if (raw.find("://") == std::string::npos) raw = "http://" + raw;
          result = raw;
        }
      }
    }
  }
  RegCloseKey(key);
  return result;
}
#endif

}  // namespace

AccountSyncClient::AccountSyncClient() = default;

AccountSyncClient::~AccountSyncClient() { Shutdown(); }

void AccountSyncClient::Initialize(const std::filesystem::path& cache_dir) {
  Shutdown();
  {
    std::lock_guard lock(state_mutex_);
    state_path_ = cache_dir / "account_sync.json";
    LoadStateLocked();
  }
  {
    std::lock_guard lock(queue_mutex_);
    stopping_ = false;
  }
  worker_ = std::thread([this] { WorkerLoop(); });
}

void AccountSyncClient::Shutdown() {
  {
    std::lock_guard lock(queue_mutex_);
    stopping_ = true;
    jobs_.clear();
  }
  queue_cv_.notify_all();
  if (worker_.joinable()) worker_.join();
}

bool AccountSyncClient::IsLoggedIn() const {
  std::lock_guard lock(state_mutex_);
  return !token_.empty() && !username_.empty();
}

std::string AccountSyncClient::Username() const {
  std::lock_guard lock(state_mutex_);
  return username_;
}

std::string AccountSyncClient::AuthToken() const {
  std::lock_guard lock(state_mutex_);
  return token_;
}

std::string AccountSyncClient::LastError() const {
  std::lock_guard lock(state_mutex_);
  return last_error_;
}

int64_t AccountSyncClient::NowUnixSeconds() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

std::string AccountSyncClient::NormalizeServerKey(const std::string& key) {
  std::string value = key;
  while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front())))
    value.erase(value.begin());
  while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back())))
    value.pop_back();
  std::transform(value.begin(), value.end(), value.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return value.empty() ? "public" : value;
}

std::string AccountSyncClient::LocalPlatformName() {
#if defined(_WIN32)
  return "windows";
#elif defined(__APPLE__)
  return "macos";
#elif defined(__linux__)
  return "linux";
#else
  return "unknown";
#endif
}

std::string AccountSyncClient::LocalHostName() {
#ifdef _WIN32
  wchar_t wide_name[256]{};
  DWORD size = static_cast<DWORD>(std::size(wide_name));
  if (GetComputerNameExW(ComputerNameDnsHostname, wide_name, &size) && size > 0) {
    int utf8_len = WideCharToMultiByte(CP_UTF8, 0, wide_name, static_cast<int>(size),
                                       nullptr, 0, nullptr, nullptr);
    if (utf8_len > 0) {
      std::string out(static_cast<size_t>(utf8_len), '\0');
      WideCharToMultiByte(CP_UTF8, 0, wide_name, static_cast<int>(size),
                          out.data(), utf8_len, nullptr, nullptr);
      return out;
    }
  }
  return "Windows-PC";
#else
  char name[256]{};
  if (gethostname(name, sizeof(name) - 1) == 0 && name[0] != '\0') {
    name[sizeof(name) - 1] = '\0';
    return std::string(name);
  }
  return "CrossDesk-Host";
#endif
}

void AccountSyncClient::RequestLogin(const std::string& server_url, const HttpProxyRoute& proxy,
                                     const std::string& username, const std::string& password,
                                     const std::string& device_id) {
  Job job;
  job.kind = Job::Kind::Login;
  job.server_url = CleanBaseUrl(server_url);
  job.proxy = proxy;
  job.username = username;
  job.password = password;
  job.device_id = device_id;
  {
    std::lock_guard lock(queue_mutex_);
    if (stopping_) return;
    jobs_.push_back(std::move(job));
  }
  queue_cv_.notify_one();
}

void AccountSyncClient::RequestRegister(const std::string& server_url, const HttpProxyRoute& proxy,
                                        const std::string& username, const std::string& password,
                                        const std::string& invite_code,
                                        const std::string& device_id) {
  Job job;
  job.kind = Job::Kind::Register;
  job.server_url = CleanBaseUrl(server_url);
  job.proxy = proxy;
  job.username = username;
  job.password = password;
  job.invite_code = invite_code;
  job.device_id = device_id;
  {
    std::lock_guard lock(queue_mutex_);
    if (stopping_) return;
    jobs_.push_back(std::move(job));
  }
  queue_cv_.notify_one();
}

void AccountSyncClient::RequestLogout(const std::string& server_url, const HttpProxyRoute& proxy) {
  Job job;
  job.kind = Job::Kind::Logout;
  job.server_url = CleanBaseUrl(server_url);
  job.proxy = proxy;
  {
    std::lock_guard lock(queue_mutex_);
    if (stopping_) return;
    jobs_.push_back(std::move(job));
  }
  queue_cv_.notify_one();
}

void AccountSyncClient::RequestSync(SyncRequest request) {
  request.server_url = CleanBaseUrl(request.server_url);
  request.server_key = NormalizeServerKey(request.server_key);
  Job job;
  job.kind = Job::Kind::Sync;
  job.server_url = request.server_url;
  job.proxy = request.proxy;
  job.sync_request = std::move(request);
  {
    std::lock_guard lock(queue_mutex_);
    if (stopping_) return;
    // Coalesce queued sync jobs so rapid local edits do not stack redundant HTTP calls.
    jobs_.erase(std::remove_if(jobs_.begin(), jobs_.end(),
                               [](const Job& j) { return j.kind == Job::Kind::Sync; }),
                jobs_.end());
    jobs_.push_back(std::move(job));
  }
  queue_cv_.notify_one();
}

std::optional<AccountSyncClient::AuthResult> AccountSyncClient::PollAuthResult() {
  std::lock_guard lock(result_mutex_);
  if (auth_results_.empty()) return std::nullopt;
  auto result = std::move(auth_results_.front());
  auth_results_.pop_front();
  return result;
}

std::optional<AccountSyncClient::SyncResult> AccountSyncClient::PollSyncResult() {
  std::lock_guard lock(result_mutex_);
  if (sync_results_.empty()) return std::nullopt;
  auto result = std::move(sync_results_.front());
  sync_results_.pop_front();
  return result;
}

void AccountSyncClient::NoteDeviceModified(const std::string& server_key,
                                           const std::string& remote_id, int64_t timestamp) {
  if (remote_id.empty()) return;
  const auto key = NormalizeServerKey(server_key);
  const int64_t ts = timestamp > 0 ? timestamp : NowUnixSeconds();
  std::lock_guard lock(state_mutex_);
  device_updated_at_[key][remote_id] = std::max(device_updated_at_[key][remote_id], ts);
  deleted_devices_[key].erase(remote_id);
  SaveStateLocked();
}

void AccountSyncClient::NoteDeviceDeleted(const std::string& server_key,
                                          const std::string& remote_id, int64_t timestamp) {
  if (remote_id.empty()) return;
  const auto key = NormalizeServerKey(server_key);
  const int64_t ts = timestamp > 0 ? timestamp : NowUnixSeconds();
  std::lock_guard lock(state_mutex_);
  deleted_devices_[key][remote_id] = ts;
  device_updated_at_[key][remote_id] = ts;
  SaveStateLocked();
}

void AccountSyncClient::NoteGroupModified(const std::string& server_key,
                                          const std::string& group_name, int64_t timestamp) {
  if (group_name.empty()) return;
  const auto key = NormalizeServerKey(server_key);
  const int64_t ts = timestamp > 0 ? timestamp : NowUnixSeconds();
  std::lock_guard lock(state_mutex_);
  group_updated_at_[key][group_name] = std::max(group_updated_at_[key][group_name], ts);
  deleted_groups_[key].erase(group_name);
  SaveStateLocked();
}

void AccountSyncClient::NoteGroupDeleted(const std::string& server_key,
                                         const std::string& group_name, int64_t timestamp) {
  if (group_name.empty()) return;
  const auto key = NormalizeServerKey(server_key);
  const int64_t ts = timestamp > 0 ? timestamp : NowUnixSeconds();
  std::lock_guard lock(state_mutex_);
  deleted_groups_[key][group_name] = ts;
  group_updated_at_[key][group_name] = ts;
  SaveStateLocked();
}

int64_t AccountSyncClient::DeviceUpdatedAt(const std::string& server_key,
                                           const std::string& remote_id) const {
  const auto key = NormalizeServerKey(server_key);
  std::lock_guard lock(state_mutex_);
  const auto s = device_updated_at_.find(key);
  if (s == device_updated_at_.end()) return 0;
  const auto it = s->second.find(remote_id);
  return it == s->second.end() ? 0 : it->second;
}

int64_t AccountSyncClient::GroupUpdatedAt(const std::string& server_key,
                                          const std::string& group_name) const {
  const auto key = NormalizeServerKey(server_key);
  std::lock_guard lock(state_mutex_);
  const auto s = group_updated_at_.find(key);
  if (s == group_updated_at_.end()) return 0;
  const auto it = s->second.find(group_name);
  return it == s->second.end() ? 0 : it->second;
}

std::map<std::string, int64_t> AccountSyncClient::DeletedDevices(
    const std::string& server_key) const {
  const auto key = NormalizeServerKey(server_key);
  std::lock_guard lock(state_mutex_);
  const auto it = deleted_devices_.find(key);
  return it == deleted_devices_.end() ? std::map<std::string, int64_t>{} : it->second;
}

std::map<std::string, int64_t> AccountSyncClient::DeletedGroups(
    const std::string& server_key) const {
  const auto key = NormalizeServerKey(server_key);
  std::lock_guard lock(state_mutex_);
  const auto it = deleted_groups_.find(key);
  return it == deleted_groups_.end() ? std::map<std::string, int64_t>{} : it->second;
}

void AccountSyncClient::RecordCloudDeviceTimestamp(const std::string& server_key,
                                                   const std::string& remote_id,
                                                   int64_t timestamp, bool deleted) {
  const auto key = NormalizeServerKey(server_key);
  std::lock_guard lock(state_mutex_);
  if (timestamp > device_updated_at_[key][remote_id]) {
    device_updated_at_[key][remote_id] = timestamp;
  }
  if (deleted) {
    deleted_devices_[key][remote_id] = timestamp;
  } else {
    deleted_devices_[key].erase(remote_id);
  }
}

void AccountSyncClient::RecordCloudGroupTimestamp(const std::string& server_key,
                                                  const std::string& group_name,
                                                  int64_t timestamp, bool deleted) {
  const auto key = NormalizeServerKey(server_key);
  std::lock_guard lock(state_mutex_);
  if (timestamp > group_updated_at_[key][group_name]) {
    group_updated_at_[key][group_name] = timestamp;
  }
  if (deleted) {
    deleted_groups_[key][group_name] = timestamp;
  } else {
    deleted_groups_[key].erase(group_name);
  }
}

void AccountSyncClient::SaveState() {
  std::lock_guard lock(state_mutex_);
  SaveStateLocked();
}

void AccountSyncClient::UpdateHeartbeatOnline(
    const std::string& server_key, const std::unordered_map<std::string, bool>& online_map) {
  const auto key = NormalizeServerKey(server_key);
  std::lock_guard lock(state_mutex_);
  heartbeat_server_key_ = key;
  heartbeat_online_ = online_map;
}

bool AccountSyncClient::IsHeartbeatOnline(const std::string& server_key,
                                          const std::string& remote_id) const {
  const auto key = NormalizeServerKey(server_key);
  std::lock_guard lock(state_mutex_);
  if (heartbeat_server_key_ != key) return false;
  const auto it = heartbeat_online_.find(remote_id);
  return it != heartbeat_online_.end() && it->second;
}

void AccountSyncClient::UpdateDeviceCloudMeta(
    const std::string& server_key,
    const std::unordered_map<std::string, DeviceCloudMeta>& meta_map) {
  const auto key = NormalizeServerKey(server_key);
  std::lock_guard lock(state_mutex_);
  heartbeat_server_key_ = key;
  device_cloud_meta_ = meta_map;
}

std::optional<AccountSyncClient::DeviceCloudMeta> AccountSyncClient::GetDeviceCloudMeta(
    const std::string& server_key, const std::string& remote_id) const {
  const auto key = NormalizeServerKey(server_key);
  std::lock_guard lock(state_mutex_);
  if (heartbeat_server_key_ != key) return std::nullopt;
  const auto it = device_cloud_meta_.find(remote_id);
  if (it == device_cloud_meta_.end()) return std::nullopt;
  return it->second;
}

void AccountSyncClient::ClearHeartbeatOnline() {
  std::lock_guard lock(state_mutex_);
  heartbeat_online_.clear();
  device_cloud_meta_.clear();
}

void AccountSyncClient::LoadStateLocked() {
  username_.clear();
  token_.clear();
  device_updated_at_.clear();
  deleted_devices_.clear();
  group_updated_at_.clear();
  deleted_groups_.clear();
  if (state_path_.empty() || !std::filesystem::exists(state_path_)) return;
  try {
    const auto raw = private_file::Read(state_path_);
    const auto doc = nlohmann::json::parse(raw, nullptr, false);
    if (!doc.is_object()) return;
    username_ = doc.value("username", "");
    token_ = doc.value("token", "");
    auto load_map = [](const nlohmann::json& obj,
                       std::map<std::string, std::map<std::string, int64_t>>& dest) {
      if (!obj.is_object()) return;
      for (const auto& [sk, entries] : obj.items()) {
        if (!entries.is_object()) continue;
        for (const auto& [id, ts] : entries.items()) {
          if (ts.is_number_integer()) dest[sk][id] = ts.get<int64_t>();
        }
      }
    };
    if (doc.contains("device_updated_at")) load_map(doc["device_updated_at"], device_updated_at_);
    if (doc.contains("deleted_devices")) load_map(doc["deleted_devices"], deleted_devices_);
    if (doc.contains("group_updated_at")) load_map(doc["group_updated_at"], group_updated_at_);
    if (doc.contains("deleted_groups")) load_map(doc["deleted_groups"], deleted_groups_);
  } catch (const std::exception& exc) {
    LOG_WARN("Failed to load account sync state: {}", exc.what());
  }
}

void AccountSyncClient::SaveStateLocked() {
  if (state_path_.empty()) return;
  try {
    nlohmann::json doc = {
        {"version", 1},
        {"username", username_},
        {"token", token_},
        {"device_updated_at", device_updated_at_},
        {"deleted_devices", deleted_devices_},
        {"group_updated_at", group_updated_at_},
        {"deleted_groups", deleted_groups_},
    };
    private_file::EnsureDirectory(state_path_.parent_path(), true);
    private_file::Write(state_path_, doc.dump());
  } catch (const std::exception& exc) {
    LOG_WARN("Failed to save account sync state: {}", exc.what());
  }
}

void AccountSyncClient::WorkerLoop() {
  InitializeCurl();
  while (true) {
    Job job;
    {
      std::unique_lock lock(queue_mutex_);
      queue_cv_.wait(lock, [this] { return stopping_ || !jobs_.empty(); });
      if (stopping_) break;
      job = std::move(jobs_.front());
      jobs_.pop_front();
    }
    busy_.store(true);
    RunJob(job);
    busy_.store(false);
  }
}

bool AccountSyncClient::HttpPostJson(const HttpProxyRoute& proxy, const std::string& url,
                                     const std::string& token, const std::string& body,
                                     long& http_status, std::string& response_body,
                                     std::string& error_out) {
  http_status = 0;
  response_body.clear();
  error_out.clear();

  const auto perform = [&](const HttpProxyRoute& route, bool force_http11,
                           CURLcode& out_code) -> bool {
    response_body.clear();
    http_status = 0;
    auto handle = MakeHttpsRequest(route, url, false, 15L);
    if (!handle) {
      out_code = CURLE_FAILED_INIT;
      return false;
    }
    CURL* c = handle.get();
    // Read JSON error responses on 4xx/5xx instead of failing before body delivery.
    curl_easy_setopt(c, CURLOPT_FAILONERROR, 0L);
    curl_easy_setopt(c, CURLOPT_POST, 1L);
    curl_easy_setopt(c, CURLOPT_POSTFIELDS, body.data());
    curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(body.size()));
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, CurlWriteCallback);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &response_body);
    if (force_http11) {
      curl_easy_setopt(c, CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_1_1));
    }

    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    headers = curl_slist_append(headers, "Accept: application/json");
    std::string auth_header;
    if (!token.empty()) {
      auth_header = "Authorization: Bearer " + token;
      headers = curl_slist_append(headers, auth_header.c_str());
    }
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, headers);

    out_code = curl_easy_perform(c);
    if (out_code == CURLE_OK) {
      curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &http_status);
    }
    curl_slist_free_all(headers);
    return out_code == CURLE_OK;
  };

  CURLcode code = CURLE_OK;
  if (perform(proxy, false, code)) return true;

  LOG_WARN("AccountSync POST {} failed (attempt 1, direct={}): curl={} ({})",
           url, proxy.url.empty(), static_cast<int>(code), curl_easy_strerror(code));

  // Retry once over HTTP/1.1 on transient transport/HTTP2 failures.
  const bool retryable =
      code == CURLE_COULDNT_CONNECT || code == CURLE_OPERATION_TIMEDOUT ||
      code == CURLE_SSL_CONNECT_ERROR || code == CURLE_SEND_ERROR ||
      code == CURLE_RECV_ERROR || code == CURLE_GOT_NOTHING ||
      code == CURLE_HTTP2 || code == CURLE_HTTP2_STREAM;
  if (retryable && perform(proxy, true, code)) return true;

#ifdef _WIN32
  // When CrossDesk is set to direct mode but a Windows system proxy (e.g.
  // FlClash / corporate proxy) is active and direct HTTPS failed, fall back
  // once to the Windows system proxy before reporting a network error.
  if (proxy.url.empty() && code != CURLE_PEER_FAILED_VERIFICATION &&
      code != CURLE_SSL_CACERT_BADFILE) {
    const std::string sys_proxy = ReadWindowsSystemHttpsProxy();
    if (!sys_proxy.empty()) {
      HttpProxyRoute fallback_route;
      fallback_route.url = sys_proxy;
      fallback_route.valid = true;
      CURLcode fallback_code = CURLE_OK;
      LOG_INFO("AccountSync POST {} retrying via Windows system proxy {}", url, sys_proxy);
      if (perform(fallback_route, true, fallback_code)) return true;
      LOG_WARN("AccountSync POST {} system proxy fallback failed: curl={} ({})",
               url, static_cast<int>(fallback_code), curl_easy_strerror(fallback_code));
      code = fallback_code;
    }
  }
#endif

  error_out = (code == CURLE_PEER_FAILED_VERIFICATION || code == CURLE_SSL_CACERT_BADFILE)
                  ? "tls_error"
                  : "network_error";
  return false;
}

void AccountSyncClient::RunJob(const Job& job) {
  if (job.kind == Job::Kind::Login || job.kind == Job::Kind::Register) {
    AuthResult result;
    result.is_register = (job.kind == Job::Kind::Register);
    const std::string endpoint =
        job.server_url + (result.is_register ? "/v1/auth/register" : "/v1/auth/login");
    nlohmann::json payload = {
        {"username", job.username},
        {"password", job.password},
        {"device_id", job.device_id},
        {"device_name", LocalHostName()},
        {"platform", LocalPlatformName()},
    };
    if (result.is_register && !job.invite_code.empty()) {
      payload["invite_code"] = job.invite_code;
    }
    long status = 0;
    std::string response;
    std::string net_err;
    if (!HttpPostJson(job.proxy, endpoint, "", payload.dump(), status, response, net_err)) {
      result.error_code = net_err;
    } else {
      const auto parsed = nlohmann::json::parse(response, nullptr, false);
      if (status == 200 && parsed.is_object() && parsed.value("ok", false) &&
          parsed.contains("token") && parsed["token"].is_string()) {
        result.ok = true;
        result.username = parsed.contains("user") && parsed["user"].is_object()
                              ? parsed["user"].value("username", job.username)
                              : job.username;
        const std::string new_token = parsed["token"].get<std::string>();
        {
          std::lock_guard lock(state_mutex_);
          username_ = result.username;
          token_ = new_token;
          last_error_.clear();
          SaveStateLocked();
        }
      } else {
        result.error_code = parsed.is_object() ? parsed.value("error", "auth_failed") : "auth_failed";
      }
    }
    if (!result.ok) {
      std::lock_guard lock(state_mutex_);
      last_error_ = result.error_code;
    }
    std::lock_guard lock(result_mutex_);
    auth_results_.push_back(std::move(result));
    return;
  }

  if (job.kind == Job::Kind::Logout) {
    std::string old_token;
    {
      std::lock_guard lock(state_mutex_);
      old_token = token_;
      token_.clear();
      username_.clear();
      last_error_.clear();
      heartbeat_online_.clear();
      device_cloud_meta_.clear();
      SaveStateLocked();
    }
    if (!old_token.empty() && !job.server_url.empty()) {
      long status = 0;
      std::string response, net_err;
      HttpPostJson(job.proxy, job.server_url + "/v1/auth/logout", old_token, "{}", status, response,
                   net_err);
    }
    AuthResult result;
    result.is_logout = true;
    result.ok = true;
    std::lock_guard lock(result_mutex_);
    auth_results_.push_back(std::move(result));
    return;
  }

  // Job::Kind::Sync
  SyncResult result;
  result.server_key = job.sync_request.server_key;
  std::string token;
  {
    std::lock_guard lock(state_mutex_);
    token = token_;
  }
  if (token.empty()) {
    result.error_code = "not_logged_in";
    std::lock_guard lock(result_mutex_);
    sync_results_.push_back(std::move(result));
    return;
  }

  nlohmann::json payload = {
      {"server_key", job.sync_request.server_key},
      {"groups", nlohmann::json::array()},
      {"devices", nlohmann::json::array()},
  };
  if (!job.sync_request.self_device.remote_id.empty()) {
    nlohmann::json self_json = {
        {"remote_id", job.sync_request.self_device.remote_id},
        {"host_name", job.sync_request.self_device.host_name},
        {"platform", job.sync_request.self_device.platform},
        {"password", job.sync_request.self_device.password},
    };
    if (job.sync_request.self_device.cpu_percent >= 0.0)
      self_json["cpu_percent"] = job.sync_request.self_device.cpu_percent;
    if (job.sync_request.self_device.mem_percent >= 0.0)
      self_json["mem_percent"] = job.sync_request.self_device.mem_percent;
    if (job.sync_request.self_device.mem_used_gb >= 0.0)
      self_json["mem_used_gb"] = job.sync_request.self_device.mem_used_gb;
    if (job.sync_request.self_device.mem_total_gb >= 0.0)
      self_json["mem_total_gb"] = job.sync_request.self_device.mem_total_gb;
    if (job.sync_request.self_device.disk_free_gb >= 0.0)
      self_json["disk_free_gb"] = job.sync_request.self_device.disk_free_gb;
    if (job.sync_request.self_device.disk_total_gb >= 0.0)
      self_json["disk_total_gb"] = job.sync_request.self_device.disk_total_gb;
    if (!job.sync_request.self_device.app_version.empty())
      self_json["app_version"] = job.sync_request.self_device.app_version;
    payload["self_device"] = std::move(self_json);
  }
  for (const auto& g : job.sync_request.groups) {
    payload["groups"].push_back({
        {"name", g.name},
        {"deleted", g.deleted},
        {"updated_at", g.updated_at},
    });
  }
  for (const auto& d : job.sync_request.devices) {
    payload["devices"].push_back({
        {"remote_id", d.remote_id},
        {"host_name", d.host_name},
        {"alias", d.alias},
        {"platform", d.platform},
        {"password", d.password},
        {"has_password", d.has_password},
        {"clear_password", d.clear_password},
        {"groups", d.groups},
        {"deleted", d.deleted},
        {"updated_at", d.updated_at},
    });
  }

  long status = 0;
  std::string response;
  std::string net_err;
  if (!HttpPostJson(job.proxy, job.server_url + "/v1/sync", token, payload.dump(), status, response,
                    net_err)) {
    result.error_code = net_err;
  } else if (status == 401) {
    result.unauthorized = true;
    result.error_code = "unauthorized";
    std::lock_guard lock(state_mutex_);
    token_.clear();
    username_.clear();
    heartbeat_online_.clear();
    device_cloud_meta_.clear();
    last_error_ = "unauthorized";
    SaveStateLocked();
  } else {
    const auto parsed = nlohmann::json::parse(response, nullptr, false);
    if (status == 200 && parsed.is_object() && parsed.value("ok", false)) {
      result.ok = true;
      result.server_time = parsed.value("server_time", NowUnixSeconds());
      if (parsed.contains("groups") && parsed["groups"].is_array()) {
        for (const auto& g : parsed["groups"]) {
          if (!g.is_object()) continue;
          SyncedGroup sg;
          sg.name = g.value("name", "");
          sg.deleted = g.value("deleted", false);
          sg.updated_at = g.value("updated_at", int64_t{0});
          if (!sg.name.empty()) result.groups.push_back(std::move(sg));
        }
      }
      if (parsed.contains("devices") && parsed["devices"].is_array()) {
        for (const auto& d : parsed["devices"]) {
          if (!d.is_object()) continue;
          SyncedDevice sd;
          sd.remote_id = d.value("remote_id", "");
          sd.host_name = d.value("host_name", "");
          sd.alias = d.value("alias", "");
          sd.platform = d.value("platform", "unknown");
          sd.password = d.value("password", "");
          sd.has_password = d.value("has_password", false) && !sd.password.empty();
          sd.is_self_registered = d.value("is_self_registered", false);
          sd.online_heartbeat = d.value("online_heartbeat", false);
          sd.last_heartbeat_at = d.value("last_heartbeat_at", int64_t{0});
          sd.updated_at = d.value("updated_at", int64_t{0});
          sd.deleted = d.value("deleted", false);
          sd.public_ip = d.value("public_ip", "");
          sd.ip_location = d.value("ip_location", "");
          sd.cpu_percent = d.value("cpu_percent", -1.0);
          sd.mem_percent = d.value("mem_percent", -1.0);
          sd.mem_used_gb = d.value("mem_used_gb", -1.0);
          sd.mem_total_gb = d.value("mem_total_gb", -1.0);
          sd.disk_free_gb = d.value("disk_free_gb", -1.0);
          sd.disk_total_gb = d.value("disk_total_gb", -1.0);
          sd.app_version = d.value("app_version", "");
          if (d.contains("groups") && d["groups"].is_array()) {
            for (const auto& gn : d["groups"]) {
              if (gn.is_string() && !gn.get<std::string>().empty())
                sd.groups.push_back(gn.get<std::string>());
            }
          }
          if (!sd.remote_id.empty()) result.devices.push_back(std::move(sd));
        }
      }
      last_sync_time_.store(NowUnixSeconds());
      std::lock_guard lock(state_mutex_);
      last_error_.clear();
    } else {
      result.error_code = parsed.is_object() ? parsed.value("error", "sync_failed") : "sync_failed";
      std::lock_guard lock(state_mutex_);
      last_error_ = result.error_code;
    }
  }

  std::lock_guard lock(result_mutex_);
  sync_results_.push_back(std::move(result));
}

}  // namespace crossdesk
