#ifndef CROSSDESK_GUI_RUNTIME_ACCOUNT_SYNC_H_
#define CROSSDESK_GUI_RUNTIME_ACCOUNT_SYNC_H_

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "network/https_proxy.h"

namespace crossdesk {

class AccountSyncClient {
 public:
  struct SyncedGroup {
    std::string name;
    bool deleted = false;
    int64_t updated_at = 0;
  };

  struct SyncedDevice {
    std::string remote_id;
    std::string host_name;
    std::string alias;
    std::string platform = "unknown";
    std::string password;
    bool has_password = false;
    bool clear_password = false;
    std::vector<std::string> groups;
    bool is_self_registered = false;
    bool online_heartbeat = false;
    int64_t last_heartbeat_at = 0;
    int64_t updated_at = 0;
    bool deleted = false;
    std::string public_ip;
    std::string ip_location;
    double cpu_percent = -1.0;
    double mem_percent = -1.0;
    double mem_used_gb = -1.0;
    double mem_total_gb = -1.0;
    double disk_free_gb = -1.0;
    double disk_total_gb = -1.0;
    std::string app_version;
  };

  struct DeviceCloudMeta {
    bool online_heartbeat = false;
    std::string public_ip;
    std::string ip_location;
    double cpu_percent = -1.0;
    double mem_percent = -1.0;
    double mem_used_gb = -1.0;
    double mem_total_gb = -1.0;
    double disk_free_gb = -1.0;
    double disk_total_gb = -1.0;
    std::string app_version;
  };

  struct SelfDeviceInfo {
    std::string remote_id;
    std::string host_name;
    std::string platform = "unknown";
    std::string password;
    double cpu_percent = -1.0;
    double mem_percent = -1.0;
    double mem_used_gb = -1.0;
    double mem_total_gb = -1.0;
    double disk_free_gb = -1.0;
    double disk_total_gb = -1.0;
    std::string app_version;
  };

  struct SyncRequest {
    std::string server_url;
    HttpProxyRoute proxy;
    std::string server_key;
    SelfDeviceInfo self_device;
    std::vector<SyncedGroup> groups;
    std::vector<SyncedDevice> devices;
  };

  struct AuthResult {
    bool is_register = false;
    bool is_logout = false;
    bool ok = false;
    std::string username;
    std::string error_code;
  };

  struct SyncResult {
    bool ok = false;
    bool unauthorized = false;
    std::string server_key;
    std::string error_code;
    int64_t server_time = 0;
    std::vector<SyncedGroup> groups;
    std::vector<SyncedDevice> devices;
  };

  AccountSyncClient();
  ~AccountSyncClient();

  AccountSyncClient(const AccountSyncClient&) = delete;
  AccountSyncClient& operator=(const AccountSyncClient&) = delete;

  void Initialize(const std::filesystem::path& cache_dir);
  void Shutdown();

  bool IsLoggedIn() const;
  std::string Username() const;
  std::string AuthToken() const;
  bool IsBusy() const { return busy_.load(); }
  int64_t LastSyncTime() const { return last_sync_time_.load(); }
  std::string LastError() const;

  void RequestLogin(const std::string& server_url, const HttpProxyRoute& proxy,
                    const std::string& username, const std::string& password,
                    const std::string& device_id);
  void RequestRegister(const std::string& server_url, const HttpProxyRoute& proxy,
                       const std::string& username, const std::string& password,
                       const std::string& invite_code, const std::string& device_id);
  void RequestLogout(const std::string& server_url, const HttpProxyRoute& proxy);
  void RequestSync(SyncRequest request);

  std::optional<AuthResult> PollAuthResult();
  std::optional<SyncResult> PollSyncResult();

  // Persistent LWW metadata and tombstones (per signaling server key)
  void NoteDeviceModified(const std::string& server_key, const std::string& remote_id,
                          int64_t timestamp = 0);
  void NoteDeviceDeleted(const std::string& server_key, const std::string& remote_id,
                         int64_t timestamp = 0);
  void NoteGroupModified(const std::string& server_key, const std::string& group_name,
                         int64_t timestamp = 0);
  void NoteGroupDeleted(const std::string& server_key, const std::string& group_name,
                        int64_t timestamp = 0);

  int64_t DeviceUpdatedAt(const std::string& server_key, const std::string& remote_id) const;
  int64_t GroupUpdatedAt(const std::string& server_key, const std::string& group_name) const;
  std::map<std::string, int64_t> DeletedDevices(const std::string& server_key) const;
  std::map<std::string, int64_t> DeletedGroups(const std::string& server_key) const;

  void RecordCloudDeviceTimestamp(const std::string& server_key, const std::string& remote_id,
                                  int64_t timestamp, bool deleted);
  void RecordCloudGroupTimestamp(const std::string& server_key, const std::string& group_name,
                                 int64_t timestamp, bool deleted);
  void SaveState();

  void UpdateHeartbeatOnline(const std::string& server_key,
                             const std::unordered_map<std::string, bool>& online_map);
  bool IsHeartbeatOnline(const std::string& server_key, const std::string& remote_id) const;
  void UpdateDeviceCloudMeta(const std::string& server_key,
                             const std::unordered_map<std::string, DeviceCloudMeta>& meta_map);
  std::optional<DeviceCloudMeta> GetDeviceCloudMeta(const std::string& server_key,
                                                    const std::string& remote_id) const;
  void ClearHeartbeatOnline();

  static std::string LocalHostName();
  static std::string LocalPlatformName();
  static std::string NormalizeServerKey(const std::string& key);
  static int64_t NowUnixSeconds();

 private:
  struct Job {
    enum class Kind { Login, Register, Logout, Sync };
    Kind kind = Kind::Sync;
    std::string server_url;
    HttpProxyRoute proxy;
    std::string username;
    std::string password;
    std::string invite_code;
    std::string device_id;
    SyncRequest sync_request;
  };

  void WorkerLoop();
  void RunJob(const Job& job);
  bool HttpPostJson(const HttpProxyRoute& proxy, const std::string& url,
                    const std::string& token, const std::string& body,
                    long& http_status, std::string& response_body,
                    std::string& error_out);
  void LoadStateLocked();
  void SaveStateLocked();

  std::filesystem::path state_path_;
  mutable std::mutex state_mutex_;
  std::string username_;
  std::string token_;
  std::string last_error_;
  std::map<std::string, std::map<std::string, int64_t>> device_updated_at_;
  std::map<std::string, std::map<std::string, int64_t>> deleted_devices_;
  std::map<std::string, std::map<std::string, int64_t>> group_updated_at_;
  std::map<std::string, std::map<std::string, int64_t>> deleted_groups_;
  std::string heartbeat_server_key_;
  std::unordered_map<std::string, bool> heartbeat_online_;
  std::unordered_map<std::string, DeviceCloudMeta> device_cloud_meta_;

  std::atomic<bool> busy_{false};
  std::atomic<int64_t> last_sync_time_{0};

  std::mutex queue_mutex_;
  std::condition_variable queue_cv_;
  std::deque<Job> jobs_;
  bool stopping_ = false;
  std::thread worker_;

  std::mutex result_mutex_;
  std::deque<AuthResult> auth_results_;
  std::deque<SyncResult> sync_results_;
};

}  // namespace crossdesk

#endif  // CROSSDESK_GUI_RUNTIME_ACCOUNT_SYNC_H_
