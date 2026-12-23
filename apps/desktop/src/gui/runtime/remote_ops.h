#ifndef CROSSDESK_GUI_RUNTIME_REMOTE_OPS_H_
#define CROSSDESK_GUI_RUNTIME_REMOTE_OPS_H_

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "network/https_proxy.h"

namespace crossdesk {

class RemoteOpsEngine {
 public:
  struct CommandResult {
    std::string status = "failed";  // succeeded | failed | timeout
    int exit_code = -1;
    std::string stdout_text;
    std::string stderr_text;
    std::string error;
    int64_t duration_ms = 0;
  };

  struct TaskItem {
    std::string task_id;
    std::string batch_id;
    std::string target_device_id;
    std::string kind;  // command | file_push
    std::string status;  // pending | running | succeeded | failed | timeout
    int exit_code = 0;
    std::string stdout_text;
    std::string stderr_text;
    std::string saved_path;
    std::string error;
    int64_t duration_ms = 0;
    int64_t created_at = 0;
    int64_t started_at = 0;
    int64_t finished_at = 0;
  };

  struct BatchSnapshot {
    bool ok = false;
    bool is_file_push = false;
    std::string batch_id;
    std::string error;
    std::vector<TaskItem> tasks;
  };

  struct CommandDispatchRequest {
    std::string server_url;
    HttpProxyRoute proxy;
    std::string token;
    std::string server_key;
    std::vector<std::string> target_device_ids;
    std::string command;
    std::string shell = "powershell";  // powershell | cmd | sh
    int timeout_seconds = 30;
    std::string working_dir;
  };

  struct FilePushDispatchRequest {
    std::string server_url;
    HttpProxyRoute proxy;
    std::string token;
    std::string server_key;
    std::vector<std::string> target_device_ids;
    std::filesystem::path local_file_path;
    std::string remote_dir;
    bool overwrite = true;
  };

  RemoteOpsEngine();
  ~RemoteOpsEngine();

  RemoteOpsEngine(const RemoteOpsEngine&) = delete;
  RemoteOpsEngine& operator=(const RemoteOpsEngine&) = delete;

  void Start();
  void Shutdown();

  // Configure the background controlled-side polling agent.
  void ConfigureAgent(bool enabled, const std::string& server_url,
                      const HttpProxyRoute& proxy, const std::string& token,
                      const std::string& remote_id,
                      const std::string& default_inbox_dir);

  // Controller-side async dispatch & status polling.
  void SubmitCommand(CommandDispatchRequest request);
  void SubmitFilePush(FilePushDispatchRequest request);
  void RefreshBatch(const std::string& server_url, const HttpProxyRoute& proxy,
                    const std::string& token, const std::string& batch_id,
                    bool is_file_push);

  std::optional<BatchSnapshot> PollBatchSnapshot();
  bool IsControllerBusy() const { return controller_busy_.load(); }
  int UploadProgressPercent() const { return upload_progress_.load(); }

  // Direct cross-platform command execution helper (also covered by unit tests).
  static CommandResult ExecuteCommandLocal(const std::string& shell,
                                           const std::string& command,
                                           const std::string& working_dir,
                                           int timeout_seconds);
  static std::string DefaultInboxDirectory();
  static std::string SanitizeFilename(const std::string& raw);
  static std::string UrlEncode(const std::string& raw);

 private:
  struct AgentConfig {
    bool enabled = false;
    std::string server_url;
    HttpProxyRoute proxy;
    std::string token;
    std::string remote_id;
    std::string default_inbox_dir;
  };

  struct ControllerJob {
    enum class Kind { Command, FilePush, RefreshBatch };
    Kind kind = Kind::RefreshBatch;
    CommandDispatchRequest cmd_req;
    FilePushDispatchRequest file_req;
    std::string server_url;
    HttpProxyRoute proxy;
    std::string token;
    std::string batch_id;
    bool is_file_push = false;
  };

  void AgentLoop();
  void ExecuteAgentTask(const AgentConfig& cfg, const std::string& task_id,
                        const std::string& kind, const std::string& payload_json);
  void ReportTaskResult(const AgentConfig& cfg, const std::string& task_id,
                        const std::string& status, int exit_code,
                        const std::string& stdout_text, const std::string& stderr_text,
                        const std::string& saved_path, const std::string& error,
                        int64_t duration_ms);
  void ControllerLoop();
  void RunControllerJob(const ControllerJob& job);

  bool HttpJsonRequest(const HttpProxyRoute& proxy, const std::string& method,
                       const std::string& url, const std::string& token,
                       const std::string& body, long timeout_seconds,
                       long& http_status, std::string& response_body,
                       std::string& error_out);
  bool HttpUploadFile(const HttpProxyRoute& proxy, const std::string& url,
                      const std::string& token, const std::filesystem::path& file_path,
                      const std::string& filename, long& http_status,
                      std::string& response_body, std::string& error_out);
  bool HttpDownloadFileToTemp(const HttpProxyRoute& proxy, const std::string& url,
                              const std::string& token,
                              const std::filesystem::path& temp_path,
                              std::string& sha256_hex_out, long& http_status,
                              std::string& error_out);

  std::mutex agent_mutex_;
  std::condition_variable agent_cv_;
  AgentConfig agent_cfg_;
  bool stopping_ = false;
  std::thread agent_thread_;

  std::mutex ctrl_mutex_;
  std::condition_variable ctrl_cv_;
  std::deque<ControllerJob> ctrl_jobs_;
  std::thread ctrl_thread_;
  std::atomic<bool> controller_busy_{false};
  std::atomic<int> upload_progress_{0};

  std::mutex result_mutex_;
  std::deque<BatchSnapshot> snapshots_;
};

}  // namespace crossdesk

#endif  // CROSSDESK_GUI_RUNTIME_REMOTE_OPS_H_
