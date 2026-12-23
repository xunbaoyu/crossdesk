#include "runtime/remote_ops.h"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <nlohmann/json.hpp>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "common/filesystem_utf8.h"
#include "network/https_request.h"
#include "rd_log.h"

namespace crossdesk {
namespace {

constexpr size_t kMaxOutputBytes = 256 * 1024;
constexpr uint64_t kMaxUploadBytes = 200ULL * 1024ULL * 1024ULL;

std::string CleanBaseUrl(std::string url) {
  while (!url.empty() && std::isspace(static_cast<unsigned char>(url.front())))
    url.erase(url.begin());
  while (!url.empty() && (std::isspace(static_cast<unsigned char>(url.back())) ||
                          url.back() == '/'))
    url.pop_back();
  return url;
}

size_t CurlWriteString(char* ptr, size_t size, size_t nmemb, void* userdata) {
  const size_t total = size * nmemb;
  auto* output = static_cast<std::string*>(userdata);
  if (output->size() + total > 4 * 1024 * 1024) return 0;
  output->append(ptr, total);
  return total;
}

struct DownloadSink {
  std::ofstream file;
  EVP_MD_CTX* md_ctx = nullptr;
  bool failed = false;
};

size_t CurlWriteFileAndHash(char* ptr, size_t size, size_t nmemb, void* userdata) {
  const size_t total = size * nmemb;
  auto* sink = static_cast<DownloadSink*>(userdata);
  if (!sink || sink->failed) return 0;
  sink->file.write(ptr, static_cast<std::streamsize>(total));
  if (!sink->file.good()) {
    sink->failed = true;
    return 0;
  }
  if (sink->md_ctx && EVP_DigestUpdate(sink->md_ctx, ptr, total) != 1) {
    sink->failed = true;
    return 0;
  }
  return total;
}

struct UploadSource {
  std::ifstream file;
};

size_t CurlReadFile(char* buffer, size_t size, size_t nitems, void* userdata) {
  auto* src = static_cast<UploadSource*>(userdata);
  if (!src || !src->file.is_open()) return 0;
  src->file.read(buffer, static_cast<std::streamsize>(size * nitems));
  return static_cast<size_t>(src->file.gcount());
}

struct ProgressCtx {
  std::atomic<int>* percent = nullptr;
};

int CurlUploadProgress(void* clientp, curl_off_t /*dltotal*/, curl_off_t /*dlnow*/,
                       curl_off_t ultotal, curl_off_t ulnow) {
  auto* ctx = static_cast<ProgressCtx*>(clientp);
  if (ctx && ctx->percent && ultotal > 0) {
    const int pct = static_cast<int>(std::clamp<int64_t>((ulnow * 100) / ultotal, 0, 100));
    ctx->percent->store(pct);
  }
  return 0;
}

std::string BytesToHex(const unsigned char* data, unsigned int len) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(len * 2);
  for (unsigned int i = 0; i < len; ++i) {
    out.push_back(kHex[(data[i] >> 4) & 0x0F]);
    out.push_back(kHex[data[i] & 0x0F]);
  }
  return out;
}

void AppendBounded(std::string& dst, const char* data, size_t len) {
  if (dst.size() >= kMaxOutputBytes) return;
  const size_t avail = kMaxOutputBytes - dst.size();
  const size_t take = std::min(avail, len);
  dst.append(data, take);
  if (take < len) dst += "\n...[truncated]";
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

std::wstring Utf8ToWide(const std::string& utf8) {
  if (utf8.empty()) return {};
  const int len = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()),
                                      nullptr, 0);
  if (len <= 0) return {};
  std::wstring out(static_cast<size_t>(len), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), len);
  return out;
}

std::string WideToUtf8(const std::wstring& wide) {
  if (wide.empty()) return {};
  const int len = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
                                      nullptr, 0, nullptr, nullptr);
  if (len <= 0) return {};
  std::string out(static_cast<size_t>(len), '\0');
  WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), out.data(), len,
                      nullptr, nullptr);
  return out;
}

bool IsValidUtf8(const std::string& s) {
  size_t i = 0;
  const size_t n = s.size();
  while (i < n) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if (c < 0x80) {
      ++i;
    } else if ((c & 0xE0) == 0xC0) {
      if (i + 1 >= n || (static_cast<unsigned char>(s[i + 1]) & 0xC0) != 0x80 || c < 0xC2)
        return false;
      i += 2;
    } else if ((c & 0xF0) == 0xE0) {
      if (i + 2 >= n || (static_cast<unsigned char>(s[i + 1]) & 0xC0) != 0x80 ||
          (static_cast<unsigned char>(s[i + 2]) & 0xC0) != 0x80)
        return false;
      i += 3;
    } else if ((c & 0xF8) == 0xF0) {
      if (i + 3 >= n || (static_cast<unsigned char>(s[i + 1]) & 0xC0) != 0x80 ||
          (static_cast<unsigned char>(s[i + 2]) & 0xC0) != 0x80 ||
          (static_cast<unsigned char>(s[i + 3]) & 0xC0) != 0x80 || c > 0xF4)
        return false;
      i += 4;
    } else {
      return false;
    }
  }
  return true;
}

std::string EnsureUtf8FromWindowsOutput(const std::string& raw) {
  if (raw.empty() || IsValidUtf8(raw)) return raw;
  const UINT cp = GetOEMCP();
  const int wlen = MultiByteToWideChar(cp, 0, raw.data(), static_cast<int>(raw.size()), nullptr, 0);
  if (wlen <= 0) return raw;
  std::wstring wide(static_cast<size_t>(wlen), L'\0');
  MultiByteToWideChar(cp, 0, raw.data(), static_cast<int>(raw.size()), wide.data(), wlen);
  return WideToUtf8(wide);
}

std::string Base64EncodeBytes(const unsigned char* data, size_t len) {
  static constexpr char kTable[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  for (size_t i = 0; i < len; i += 3) {
    const uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                       ((i + 1 < len ? static_cast<uint32_t>(data[i + 1]) : 0u) << 8) |
                       (i + 2 < len ? static_cast<uint32_t>(data[i + 2]) : 0u);
    out.push_back(kTable[(v >> 18) & 0x3F]);
    out.push_back(kTable[(v >> 12) & 0x3F]);
    out.push_back(i + 1 < len ? kTable[(v >> 6) & 0x3F] : '=');
    out.push_back(i + 2 < len ? kTable[v & 0x3F] : '=');
  }
  return out;
}

std::wstring EncodePowerShellCommand(const std::string& utf8_cmd) {
  const std::string wrapped =
      "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);"
      "$OutputEncoding=[System.Text.UTF8Encoding]::new($false);" +
      utf8_cmd;
  const std::wstring wide = Utf8ToWide(wrapped);
  std::vector<unsigned char> utf16le;
  utf16le.reserve(wide.size() * 2);
  for (wchar_t ch : wide) {
    utf16le.push_back(static_cast<unsigned char>(ch & 0xFF));
    utf16le.push_back(static_cast<unsigned char>((ch >> 8) & 0xFF));
  }
  return Utf8ToWide(Base64EncodeBytes(utf16le.data(), utf16le.size()));
}
#endif

std::filesystem::path ExpandTargetDir(const std::string& raw_dir, const std::string& fallback_dir) {
  std::string dir = raw_dir;
  while (!dir.empty() && std::isspace(static_cast<unsigned char>(dir.front()))) dir.erase(dir.begin());
  while (!dir.empty() && std::isspace(static_cast<unsigned char>(dir.back()))) dir.pop_back();
  if (dir.empty()) dir = fallback_dir;
  if (dir.empty()) dir = RemoteOpsEngine::DefaultInboxDirectory();

#ifdef _WIN32
  if (dir.rfind("%USERPROFILE%", 0) == 0 || dir.rfind("%userprofile%", 0) == 0) {
    if (const char* home = std::getenv("USERPROFILE")) {
      dir = std::string(home) + dir.substr(13);
    }
  } else if (dir == "~" || dir.rfind("~\\", 0) == 0 || dir.rfind("~/", 0) == 0) {
    if (const char* home = std::getenv("USERPROFILE")) {
      dir = std::string(home) + dir.substr(1);
    }
  }
  return std::filesystem::path(Utf8ToWide(dir));
#else
  if (dir == "~" || dir.rfind("~/", 0) == 0) {
    if (const char* home = std::getenv("HOME")) {
      dir = std::string(home) + dir.substr(1);
    }
  }
  return std::filesystem::path(dir);
#endif
}

std::vector<RemoteOpsEngine::TaskItem> ParseTasksArray(const nlohmann::json& arr) {
  std::vector<RemoteOpsEngine::TaskItem> items;
  if (!arr.is_array()) return items;
  for (const auto& t : arr) {
    if (!t.is_object()) continue;
    RemoteOpsEngine::TaskItem item;
    item.task_id = t.value("task_id", "");
    item.batch_id = t.value("batch_id", "");
    item.target_device_id = t.value("target_device_id", "");
    item.kind = t.value("kind", "");
    item.status = t.value("status", "pending");
    item.exit_code = t.value("exit_code", 0);
    item.stdout_text = t.value("stdout", "");
    item.stderr_text = t.value("stderr", "");
    item.saved_path = t.value("saved_path", "");
    item.error = t.value("error", "");
    item.duration_ms = t.value("duration_ms", int64_t{0});
    item.created_at = t.value("created_at", int64_t{0});
    item.started_at = t.value("started_at", int64_t{0});
    item.finished_at = t.value("finished_at", int64_t{0});
    if (!item.task_id.empty()) items.push_back(std::move(item));
  }
  return items;
}

}  // namespace

RemoteOpsEngine::RemoteOpsEngine() = default;

RemoteOpsEngine::~RemoteOpsEngine() { Shutdown(); }

void RemoteOpsEngine::Start() {
  Shutdown();
  {
    std::lock_guard lock(agent_mutex_);
    stopping_ = false;
  }
  agent_thread_ = std::thread([this] { AgentLoop(); });
  ctrl_thread_ = std::thread([this] { ControllerLoop(); });
}

void RemoteOpsEngine::Shutdown() {
  {
    std::lock_guard lock(agent_mutex_);
    stopping_ = true;
  }
  {
    std::lock_guard lock(ctrl_mutex_);
    ctrl_jobs_.clear();
  }
  agent_cv_.notify_all();
  ctrl_cv_.notify_all();
  if (agent_thread_.joinable()) agent_thread_.join();
  if (ctrl_thread_.joinable()) ctrl_thread_.join();
}

void RemoteOpsEngine::ConfigureAgent(bool enabled, const std::string& server_url,
                                     const HttpProxyRoute& proxy, const std::string& token,
                                     const std::string& remote_id,
                                     const std::string& default_inbox_dir) {
  bool wake = false;
  {
    std::lock_guard lock(agent_mutex_);
    const bool was_active =
        agent_cfg_.enabled && !agent_cfg_.token.empty() && !agent_cfg_.remote_id.empty();
    agent_cfg_.enabled = enabled;
    agent_cfg_.server_url = CleanBaseUrl(server_url);
    agent_cfg_.proxy = proxy;
    agent_cfg_.token = token;
    agent_cfg_.remote_id = remote_id;
    agent_cfg_.default_inbox_dir = default_inbox_dir;
    const bool now_active =
        agent_cfg_.enabled && !agent_cfg_.token.empty() && !agent_cfg_.remote_id.empty();
    wake = (!was_active && now_active);
  }
  if (wake) agent_cv_.notify_one();
}

void RemoteOpsEngine::SubmitCommand(CommandDispatchRequest request) {
  request.server_url = CleanBaseUrl(request.server_url);
  ControllerJob job;
  job.kind = ControllerJob::Kind::Command;
  job.cmd_req = std::move(request);
  {
    std::lock_guard lock(ctrl_mutex_);
    if (stopping_) return;
    ctrl_jobs_.push_back(std::move(job));
  }
  ctrl_cv_.notify_one();
}

void RemoteOpsEngine::SubmitFilePush(FilePushDispatchRequest request) {
  request.server_url = CleanBaseUrl(request.server_url);
  ControllerJob job;
  job.kind = ControllerJob::Kind::FilePush;
  job.file_req = std::move(request);
  {
    std::lock_guard lock(ctrl_mutex_);
    if (stopping_) return;
    ctrl_jobs_.push_back(std::move(job));
  }
  ctrl_cv_.notify_one();
}

void RemoteOpsEngine::RefreshBatch(const std::string& server_url, const HttpProxyRoute& proxy,
                                   const std::string& token, const std::string& batch_id,
                                   bool is_file_push) {
  if (batch_id.empty() || token.empty()) return;
  ControllerJob job;
  job.kind = ControllerJob::Kind::RefreshBatch;
  job.server_url = CleanBaseUrl(server_url);
  job.proxy = proxy;
  job.token = token;
  job.batch_id = batch_id;
  job.is_file_push = is_file_push;
  {
    std::lock_guard lock(ctrl_mutex_);
    if (stopping_) return;
    // Coalesce duplicate refresh polls.
    ctrl_jobs_.erase(std::remove_if(ctrl_jobs_.begin(), ctrl_jobs_.end(),
                                    [&](const ControllerJob& j) {
                                      return j.kind == ControllerJob::Kind::RefreshBatch &&
                                             j.batch_id == batch_id;
                                    }),
                     ctrl_jobs_.end());
    ctrl_jobs_.push_back(std::move(job));
  }
  ctrl_cv_.notify_one();
}

std::optional<RemoteOpsEngine::BatchSnapshot> RemoteOpsEngine::PollBatchSnapshot() {
  std::lock_guard lock(result_mutex_);
  if (snapshots_.empty()) return std::nullopt;
  auto item = std::move(snapshots_.front());
  snapshots_.pop_front();
  return item;
}

std::string RemoteOpsEngine::DefaultInboxDirectory() {
#ifdef _WIN32
  return "C:\\CrossDesk\\inbox";
#else
  if (const char* home = std::getenv("HOME")) {
    return std::string(home) + "/Downloads/CrossDeskInbox";
  }
  return "/tmp/CrossDeskInbox";
#endif
}

std::string RemoteOpsEngine::SanitizeFilename(const std::string& raw) {
  std::string s = raw;
  for (char& c : s) {
    if (c == '\\') c = '/';
  }
  const auto slash = s.find_last_of('/');
  if (slash != std::string::npos) s = s.substr(slash + 1);
  s.erase(std::remove_if(s.begin(), s.end(),
                         [](unsigned char c) { return c < 32 || c == 127 || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|'; }),
          s.end());
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
  if (s.empty() || s == "." || s == "..") return "file.bin";
  if (s.size() > 180) s.resize(180);
  return s;
}

std::string RemoteOpsEngine::UrlEncode(const std::string& raw) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(raw.size() * 2);
  for (unsigned char c : raw) {
    if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back('%');
      out.push_back(kHex[(c >> 4) & 0x0F]);
      out.push_back(kHex[c & 0x0F]);
    }
  }
  return out;
}

RemoteOpsEngine::CommandResult RemoteOpsEngine::ExecuteCommandLocal(
    const std::string& shell, const std::string& command, const std::string& working_dir,
    int timeout_seconds) {
  CommandResult res;
  const auto start_tp = std::chrono::steady_clock::now();
  const int timeout_sec = std::clamp(timeout_seconds, 1, 300);

#ifdef _WIN32
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;

  HANDLE stdout_read = nullptr, stdout_write = nullptr;
  HANDLE stderr_read = nullptr, stderr_write = nullptr;
  if (!CreatePipe(&stdout_read, &stdout_write, &sa, 0) ||
      !CreatePipe(&stderr_read, &stderr_write, &sa, 0)) {
    res.error = "create_pipe_failed";
    if (stdout_read) CloseHandle(stdout_read);
    if (stdout_write) CloseHandle(stdout_write);
    if (stderr_read) CloseHandle(stderr_read);
    if (stderr_write) CloseHandle(stderr_write);
    return res;
  }
  SetHandleInformation(stdout_read, HANDLE_FLAG_INHERIT, 0);
  SetHandleInformation(stderr_read, HANDLE_FLAG_INHERIT, 0);

  std::wstring cmdline;
  if (shell == "powershell") {
    const std::wstring encoded = EncodePowerShellCommand(command);
    cmdline = L"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " +
              encoded;
  } else {
    cmdline = L"cmd.exe /D /C " + Utf8ToWide(command);
  }

  HANDLE job = CreateJobObjectW(nullptr, nullptr);
  if (job) {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    SetInformationJobObject(job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
  }

  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
  si.wShowWindow = SW_HIDE;
  si.hStdOutput = stdout_write;
  si.hStdError = stderr_write;
  si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

  std::wstring wide_cwd = working_dir.empty() ? std::wstring{} : Utf8ToWide(working_dir);
  const wchar_t* cwd_ptr = wide_cwd.empty() ? nullptr : wide_cwd.c_str();

  PROCESS_INFORMATION pi{};
  std::vector<wchar_t> cmd_buf(cmdline.begin(), cmdline.end());
  cmd_buf.push_back(L'\0');

  const DWORD flags = CREATE_NO_WINDOW | CREATE_SUSPENDED;
  BOOL ok = CreateProcessW(nullptr, cmd_buf.data(), nullptr, nullptr, TRUE, flags, nullptr,
                           cwd_ptr, &si, &pi);
  CloseHandle(stdout_write);
  CloseHandle(stderr_write);

  if (!ok) {
    res.error = "create_process_failed_" + std::to_string(GetLastError());
    CloseHandle(stdout_read);
    CloseHandle(stderr_read);
    if (job) CloseHandle(job);
    return res;
  }

  if (job) {
    AssignProcessToJobObject(job, pi.hProcess);
  }
  ResumeThread(pi.hThread);
  CloseHandle(pi.hThread);

  std::string raw_stdout, raw_stderr;
  auto reader_fn = [](HANDLE pipe, std::string* dst) {
    char buf[4096];
    DWORD read_bytes = 0;
    while (ReadFile(pipe, buf, sizeof(buf), &read_bytes, nullptr) && read_bytes > 0) {
      AppendBounded(*dst, buf, static_cast<size_t>(read_bytes));
    }
  };
  std::thread t_out(reader_fn, stdout_read, &raw_stdout);
  std::thread t_err(reader_fn, stderr_read, &raw_stderr);

  const DWORD wait_rc =
      WaitForSingleObject(pi.hProcess, static_cast<DWORD>(timeout_sec) * 1000u);
  bool timed_out = (wait_rc == WAIT_TIMEOUT);
  if (timed_out) {
    if (job) {
      TerminateJobObject(job, 1);
    } else {
      TerminateProcess(pi.hProcess, 1);
    }
    WaitForSingleObject(pi.hProcess, 2000);
  }

  DWORD exit_code = 1;
  GetExitCodeProcess(pi.hProcess, &exit_code);
  CloseHandle(pi.hProcess);
  if (job) CloseHandle(job);

  if (t_out.joinable()) t_out.join();
  if (t_err.joinable()) t_err.join();
  CloseHandle(stdout_read);
  CloseHandle(stderr_read);

  res.stdout_text = EnsureUtf8FromWindowsOutput(raw_stdout);
  res.stderr_text = EnsureUtf8FromWindowsOutput(raw_stderr);
  res.duration_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - start_tp)
                        .count();
  if (timed_out) {
    res.status = "timeout";
    res.exit_code = -1;
    res.error = "command_timeout";
  } else {
    res.exit_code = static_cast<int>(exit_code);
    res.status = (res.exit_code == 0) ? "succeeded" : "failed";
  }
  return res;
#else
  int out_pipe[2] = {-1, -1};
  int err_pipe[2] = {-1, -1};
  if (pipe(out_pipe) != 0 || pipe(err_pipe) != 0) {
    res.error = "pipe_failed";
    if (out_pipe[0] >= 0) close(out_pipe[0]);
    if (out_pipe[1] >= 0) close(out_pipe[1]);
    if (err_pipe[0] >= 0) close(err_pipe[0]);
    if (err_pipe[1] >= 0) close(err_pipe[1]);
    return res;
  }

  const pid_t pid = fork();
  if (pid < 0) {
    res.error = "fork_failed";
    close(out_pipe[0]);
    close(out_pipe[1]);
    close(err_pipe[0]);
    close(err_pipe[1]);
    return res;
  }
  if (pid == 0) {
    setpgid(0, 0);
    dup2(out_pipe[1], STDOUT_FILENO);
    dup2(err_pipe[1], STDERR_FILENO);
    close(out_pipe[0]);
    close(out_pipe[1]);
    close(err_pipe[0]);
    close(err_pipe[1]);
    int devnull = open("/dev/null", O_RDONLY);
    if (devnull >= 0) {
      dup2(devnull, STDIN_FILENO);
      close(devnull);
    }
    if (!working_dir.empty()) {
      (void)chdir(working_dir.c_str());
    }
    const char* sh = "/bin/sh";
    char* const argv[] = {const_cast<char*>(sh), const_cast<char*>("-c"),
                          const_cast<char*>(command.c_str()), nullptr};
    execv(sh, argv);
    _exit(127);
  }

  close(out_pipe[1]);
  close(err_pipe[1]);
  fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
  fcntl(err_pipe[0], F_SETFL, O_NONBLOCK);

  const auto deadline = start_tp + std::chrono::seconds(timeout_sec);
  bool out_open = true;
  bool err_open = true;
  bool timed_out = false;
  char buf[4096];

  while (out_open || err_open) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      timed_out = true;
      break;
    }
    const int rem_ms = static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
    struct pollfd fds[2]{};
    nfds_t nfds = 0;
    int out_idx = -1, err_idx = -1;
    if (out_open) {
      out_idx = static_cast<int>(nfds);
      fds[nfds].fd = out_pipe[0];
      fds[nfds].events = POLLIN | POLLHUP;
      ++nfds;
    }
    if (err_open) {
      err_idx = static_cast<int>(nfds);
      fds[nfds].fd = err_pipe[0];
      fds[nfds].events = POLLIN | POLLHUP;
      ++nfds;
    }
    const int prc = poll(fds, nfds, std::min(rem_ms, 200));
    if (prc > 0) {
      if (out_idx >= 0 && (fds[out_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
        const ssize_t n = read(out_pipe[0], buf, sizeof(buf));
        if (n > 0) AppendBounded(res.stdout_text, buf, static_cast<size_t>(n));
        else if (n == 0) out_open = false;
      }
      if (err_idx >= 0 && (fds[err_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
        const ssize_t n = read(err_pipe[0], buf, sizeof(buf));
        if (n > 0) AppendBounded(res.stderr_text, buf, static_cast<size_t>(n));
        else if (n == 0) err_open = false;
      }
    }
  }

  close(out_pipe[0]);
  close(err_pipe[0]);

  if (timed_out) {
    kill(-pid, SIGKILL);
    kill(pid, SIGKILL);
  }

  int status = 0;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}

  res.duration_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - start_tp)
                        .count();
  if (timed_out) {
    res.status = "timeout";
    res.exit_code = -1;
    res.error = "command_timeout";
  } else if (WIFEXITED(status)) {
    res.exit_code = WEXITSTATUS(status);
    res.status = (res.exit_code == 0) ? "succeeded" : "failed";
  } else if (WIFSIGNALED(status)) {
    res.exit_code = 128 + WTERMSIG(status);
    res.status = "failed";
    res.error = "killed_by_signal";
  } else {
    res.exit_code = -1;
    res.status = "failed";
  }
  return res;
#endif
}

bool RemoteOpsEngine::HttpJsonRequest(const HttpProxyRoute& proxy, const std::string& method,
                                      const std::string& url, const std::string& token,
                                      const std::string& body, long timeout_seconds,
                                      long& http_status, std::string& response_body,
                                      std::string& error_out) {
  http_status = 0;
  response_body.clear();
  error_out.clear();

  const auto perform = [&](const HttpProxyRoute& route, bool force_http11,
                           CURLcode& out_code) -> bool {
    response_body.clear();
    http_status = 0;
    auto handle = MakeHttpsRequest(route, url, false, timeout_seconds);
    if (!handle) {
      out_code = CURLE_FAILED_INIT;
      return false;
    }
    CURL* c = handle.get();
    curl_easy_setopt(c, CURLOPT_FAILONERROR, 0L);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, CurlWriteString);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &response_body);
    if (force_http11) {
      curl_easy_setopt(c, CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_1_1));
    }
    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, "Accept: application/json");
    if (method == "POST") {
      curl_easy_setopt(c, CURLOPT_POST, 1L);
      curl_easy_setopt(c, CURLOPT_POSTFIELDS, body.data());
      curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(body.size()));
      headers = curl_slist_append(headers, "Content-Type: application/json");
    }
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

  const bool retryable =
      code == CURLE_COULDNT_CONNECT || code == CURLE_OPERATION_TIMEDOUT ||
      code == CURLE_SSL_CONNECT_ERROR || code == CURLE_SEND_ERROR ||
      code == CURLE_RECV_ERROR || code == CURLE_GOT_NOTHING ||
      code == CURLE_HTTP2 || code == CURLE_HTTP2_STREAM;
  if (retryable && perform(proxy, true, code)) return true;

#ifdef _WIN32
  if (proxy.url.empty() && code != CURLE_PEER_FAILED_VERIFICATION &&
      code != CURLE_SSL_CACERT_BADFILE) {
    const std::string sys_proxy = ReadWindowsSystemHttpsProxy();
    if (!sys_proxy.empty()) {
      HttpProxyRoute fallback_route;
      fallback_route.url = sys_proxy;
      fallback_route.valid = true;
      CURLcode fallback_code = CURLE_OK;
      if (perform(fallback_route, true, fallback_code)) return true;
      code = fallback_code;
    }
  }
#endif

  error_out = (code == CURLE_PEER_FAILED_VERIFICATION || code == CURLE_SSL_CACERT_BADFILE)
                  ? "tls_error"
                  : "network_error";
  return false;
}

bool RemoteOpsEngine::HttpUploadFile(const HttpProxyRoute& proxy, const std::string& url,
                                     const std::string& token,
                                     const std::filesystem::path& file_path,
                                     const std::string& filename, long& http_status,
                                     std::string& response_body, std::string& error_out) {
  http_status = 0;
  response_body.clear();
  error_out.clear();
  upload_progress_.store(0);

  std::error_code ec;
  const uint64_t file_size = std::filesystem::file_size(file_path, ec);
  if (ec || file_size == 0) {
    error_out = "invalid_local_file";
    return false;
  }
  if (file_size > kMaxUploadBytes) {
    error_out = "file_too_large";
    return false;
  }

  const auto perform = [&](const HttpProxyRoute& route, CURLcode& out_code) -> bool {
    response_body.clear();
    http_status = 0;
    upload_progress_.store(0);
    UploadSource src;
    src.file.open(file_path, std::ios::binary);
    if (!src.file.is_open()) {
      out_code = CURLE_READ_ERROR;
      return false;
    }
    auto handle = MakeHttpsRequest(route, url, false, 120L);
    if (!handle) {
      out_code = CURLE_FAILED_INIT;
      return false;
    }
    CURL* c = handle.get();
    curl_easy_setopt(c, CURLOPT_FAILONERROR, 0L);
    curl_easy_setopt(c, CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_1_1));
    curl_easy_setopt(c, CURLOPT_UPLOAD, 1L);
    curl_easy_setopt(c, CURLOPT_CUSTOMREQUEST, "PUT");
    curl_easy_setopt(c, CURLOPT_READFUNCTION, CurlReadFile);
    curl_easy_setopt(c, CURLOPT_READDATA, &src);
    curl_easy_setopt(c, CURLOPT_INFILESIZE_LARGE, static_cast<curl_off_t>(file_size));
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, CurlWriteString);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &response_body);

    ProgressCtx pctx{&upload_progress_};
    curl_easy_setopt(c, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(c, CURLOPT_XFERINFOFUNCTION, CurlUploadProgress);
    curl_easy_setopt(c, CURLOPT_XFERINFODATA, &pctx);

    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, "Content-Type: application/octet-stream");
    headers = curl_slist_append(headers, "Accept: application/json");
    headers = curl_slist_append(headers, "Expect:");
    const std::string fn_hdr = "X-Filename: " + UrlEncode(filename);
    headers = curl_slist_append(headers, fn_hdr.c_str());
    const std::string auth_hdr = "Authorization: Bearer " + token;
    headers = curl_slist_append(headers, auth_hdr.c_str());
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, headers);

    out_code = curl_easy_perform(c);
    if (out_code == CURLE_OK) {
      curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &http_status);
      upload_progress_.store(100);
    }
    curl_slist_free_all(headers);
    return out_code == CURLE_OK;
  };

  CURLcode code = CURLE_OK;
  if (perform(proxy, code)) return true;

#ifdef _WIN32
  if (proxy.url.empty() && code != CURLE_PEER_FAILED_VERIFICATION &&
      code != CURLE_SSL_CACERT_BADFILE) {
    const std::string sys_proxy = ReadWindowsSystemHttpsProxy();
    if (!sys_proxy.empty()) {
      HttpProxyRoute fallback_route;
      fallback_route.url = sys_proxy;
      fallback_route.valid = true;
      CURLcode fallback_code = CURLE_OK;
      if (perform(fallback_route, fallback_code)) return true;
      code = fallback_code;
    }
  }
#endif
  error_out = "upload_network_error";
  return false;
}

bool RemoteOpsEngine::HttpDownloadFileToTemp(const HttpProxyRoute& proxy, const std::string& url,
                                             const std::string& token,
                                             const std::filesystem::path& temp_path,
                                             std::string& sha256_hex_out, long& http_status,
                                             std::string& error_out) {
  http_status = 0;
  sha256_hex_out.clear();
  error_out.clear();

  const auto perform = [&](const HttpProxyRoute& route, CURLcode& out_code) -> bool {
    http_status = 0;
    DownloadSink sink;
    sink.file.open(temp_path, std::ios::binary | std::ios::trunc);
    if (!sink.file.is_open()) {
      out_code = CURLE_WRITE_ERROR;
      return false;
    }
    sink.md_ctx = EVP_MD_CTX_new();
    if (!sink.md_ctx || EVP_DigestInit_ex(sink.md_ctx, EVP_sha256(), nullptr) != 1) {
      if (sink.md_ctx) EVP_MD_CTX_free(sink.md_ctx);
      out_code = CURLE_FAILED_INIT;
      return false;
    }

    auto handle = MakeHttpsRequest(route, url, false, 120L);
    if (!handle) {
      EVP_MD_CTX_free(sink.md_ctx);
      out_code = CURLE_FAILED_INIT;
      return false;
    }
    CURL* c = handle.get();
    curl_easy_setopt(c, CURLOPT_FAILONERROR, 0L);
    curl_easy_setopt(c, CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_1_1));
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, CurlWriteFileAndHash);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &sink);

    struct curl_slist* headers = nullptr;
    const std::string auth_hdr = "Authorization: Bearer " + token;
    headers = curl_slist_append(headers, auth_hdr.c_str());
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, headers);

    out_code = curl_easy_perform(c);
    if (out_code == CURLE_OK) {
      curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &http_status);
    }
    curl_slist_free_all(headers);
    sink.file.close();

    bool digest_ok = false;
    if (out_code == CURLE_OK && !sink.failed && http_status == 200) {
      unsigned char digest[EVP_MAX_MD_SIZE]{};
      unsigned int digest_len = 0;
      if (EVP_DigestFinal_ex(sink.md_ctx, digest, &digest_len) == 1) {
        sha256_hex_out = BytesToHex(digest, digest_len);
        digest_ok = true;
      }
    }
    EVP_MD_CTX_free(sink.md_ctx);
    return out_code == CURLE_OK && !sink.failed && (http_status != 200 || digest_ok);
  };

  CURLcode code = CURLE_OK;
  if (perform(proxy, code)) return true;

#ifdef _WIN32
  if (proxy.url.empty() && code != CURLE_PEER_FAILED_VERIFICATION &&
      code != CURLE_SSL_CACERT_BADFILE) {
    const std::string sys_proxy = ReadWindowsSystemHttpsProxy();
    if (!sys_proxy.empty()) {
      HttpProxyRoute fallback_route;
      fallback_route.url = sys_proxy;
      fallback_route.valid = true;
      CURLcode fallback_code = CURLE_OK;
      if (perform(fallback_route, fallback_code)) return true;
      code = fallback_code;
    }
  }
#endif
  error_out = "download_network_error";
  return false;
}

void RemoteOpsEngine::AgentLoop() {
  InitializeCurl();
  int backoff_ms = 4000;
  while (true) {
    AgentConfig cfg;
    {
      std::unique_lock lock(agent_mutex_);
      agent_cv_.wait_for(lock, std::chrono::milliseconds(backoff_ms),
                         [this] { return stopping_; });
      if (stopping_) break;
      cfg = agent_cfg_;
    }

    if (!cfg.enabled || cfg.server_url.empty() || cfg.token.empty() ||
        cfg.remote_id.size() != 9) {
      backoff_ms = 4000;
      continue;
    }

    nlohmann::json poll_req = {{"remote_id", cfg.remote_id}, {"max_tasks", 4}};
    long status = 0;
    std::string response, err;
    if (!HttpJsonRequest(cfg.proxy, "POST", cfg.server_url + "/v1/tasks/poll", cfg.token,
                         poll_req.dump(), 10L, status, response, err)) {
      backoff_ms = 10000;
      continue;
    }
    if (status == 401 || status == 403) {
      backoff_ms = 15000;
      continue;
    }
    if (status != 200) {
      backoff_ms = 8000;
      continue;
    }
    backoff_ms = 4000;

    const auto parsed = nlohmann::json::parse(response, nullptr, false);
    if (!parsed.is_object() || !parsed.value("ok", false) ||
        !parsed.contains("tasks") || !parsed["tasks"].is_array()) {
      continue;
    }

    for (const auto& t : parsed["tasks"]) {
      {
        std::lock_guard lock(agent_mutex_);
        if (stopping_) break;
      }
      if (!t.is_object()) continue;
      const std::string task_id = t.value("task_id", "");
      const std::string kind = t.value("kind", "");
      const std::string payload_json =
          t.contains("payload") ? t["payload"].dump() : "{}";
      if (!task_id.empty()) {
        ExecuteAgentTask(cfg, task_id, kind, payload_json);
      }
    }
  }
}

void RemoteOpsEngine::ExecuteAgentTask(const AgentConfig& cfg, const std::string& task_id,
                                       const std::string& kind, const std::string& payload_json) {
  const auto payload = nlohmann::json::parse(payload_json, nullptr, false);
  if (!payload.is_object()) {
    ReportTaskResult(cfg, task_id, "failed", -1, "", "", "", "invalid_payload", 0);
    return;
  }

  if (kind == "command") {
    const std::string command = payload.value("command", "");
    const std::string shell = payload.value("shell", "powershell");
    const std::string working_dir = payload.value("working_dir", "");
    const int timeout_sec = payload.value("timeout_seconds", 30);
    LOG_INFO("RemoteOps executing command task {} (shell={})", task_id, shell);
    const auto res = ExecuteCommandLocal(shell, command, working_dir, timeout_sec);
    ReportTaskResult(cfg, task_id, res.status, res.exit_code, res.stdout_text, res.stderr_text,
                     "", res.error, res.duration_ms);
    return;
  }

  if (kind == "file_push") {
    const auto start_tp = std::chrono::steady_clock::now();
    const std::string file_id = payload.value("file_id", "");
    const std::string filename = SanitizeFilename(payload.value("filename", "file.bin"));
    const std::string expected_sha = payload.value("sha256", "");
    const std::string remote_dir = payload.value("remote_dir", "");
    const bool overwrite = payload.value("overwrite", true);

    if (file_id.empty()) {
      ReportTaskResult(cfg, task_id, "failed", -1, "", "", "", "missing_file_id", 0);
      return;
    }

    const std::filesystem::path target_dir = ExpandTargetDir(remote_dir, cfg.default_inbox_dir);
    std::error_code ec;
    std::filesystem::create_directories(target_dir, ec);
    if (ec) {
      ReportTaskResult(cfg, task_id, "failed", -1, "", "", "",
                       "mkdir_failed:" + ec.message(), 0);
      return;
    }

#ifdef _WIN32
    const std::filesystem::path final_path = target_dir / std::filesystem::path(Utf8ToWide(filename));
    const std::filesystem::path temp_path =
        target_dir / std::filesystem::path(Utf8ToWide(filename + ".cdtmp." + task_id));
#else
    const std::filesystem::path final_path = target_dir / filename;
    const std::filesystem::path temp_path = target_dir / (filename + ".cdtmp." + task_id);
#endif

    if (!overwrite && std::filesystem::exists(final_path, ec)) {
      ReportTaskResult(cfg, task_id, "failed", -1, "", "", "", "file_already_exists", 0);
      return;
    }

    std::string actual_sha, dl_err;
    long http_status = 0;
    const std::string url = cfg.server_url + "/v1/files/" + file_id;
    const bool ok = HttpDownloadFileToTemp(cfg.proxy, url, cfg.token, temp_path, actual_sha,
                                           http_status, dl_err);
    const auto elapsed_ms = [&] {
      return std::chrono::duration_cast<std::chrono::milliseconds>(
                 std::chrono::steady_clock::now() - start_tp)
          .count();
    };

    if (!ok || http_status != 200) {
      std::filesystem::remove(temp_path, ec);
      ReportTaskResult(cfg, task_id, "failed", -1, "", "", "",
                       dl_err.empty() ? ("http_" + std::to_string(http_status)) : dl_err,
                       elapsed_ms());
      return;
    }

    if (!expected_sha.empty() && actual_sha != expected_sha) {
      std::filesystem::remove(temp_path, ec);
      ReportTaskResult(cfg, task_id, "failed", -1, "", "", "", "sha256_mismatch", elapsed_ms());
      return;
    }

    bool moved = false;
#ifdef _WIN32
    const DWORD move_flags = MOVEFILE_WRITE_THROUGH | (overwrite ? MOVEFILE_REPLACE_EXISTING : 0);
    moved = MoveFileExW(temp_path.c_str(), final_path.c_str(), move_flags) != 0;
#else
    std::filesystem::rename(temp_path, final_path, ec);
    moved = !ec;
#endif
    if (!moved) {
      std::filesystem::remove(temp_path, ec);
      ReportTaskResult(cfg, task_id, "failed", -1, "", "", "", "atomic_move_failed", elapsed_ms());
      return;
    }

    const std::string saved_utf8 = PathToUtf8(final_path);
    LOG_INFO("RemoteOps delivered file task {} -> {}", task_id, saved_utf8);
    ReportTaskResult(cfg, task_id, "succeeded", 0, "", "", saved_utf8, "", elapsed_ms());
    return;
  }

  ReportTaskResult(cfg, task_id, "failed", -1, "", "", "", "unknown_task_kind", 0);
}

void RemoteOpsEngine::ReportTaskResult(const AgentConfig& cfg, const std::string& task_id,
                                       const std::string& status, int exit_code,
                                       const std::string& stdout_text,
                                       const std::string& stderr_text,
                                       const std::string& saved_path, const std::string& error,
                                       int64_t duration_ms) {
  nlohmann::json body = {
      {"status", status},
      {"exit_code", exit_code},
      {"stdout", stdout_text},
      {"stderr", stderr_text},
      {"saved_path", saved_path},
      {"error", error},
      {"duration_ms", duration_ms},
  };
  long http_status = 0;
  std::string resp, net_err;
  HttpJsonRequest(cfg.proxy, "POST", cfg.server_url + "/v1/tasks/" + task_id + "/report",
                  cfg.token, body.dump(), 15L, http_status, resp, net_err);
}

void RemoteOpsEngine::ControllerLoop() {
  InitializeCurl();
  while (true) {
    ControllerJob job;
    {
      std::unique_lock lock(ctrl_mutex_);
      ctrl_cv_.wait(lock, [this] { return stopping_ || !ctrl_jobs_.empty(); });
      if (stopping_) break;
      job = std::move(ctrl_jobs_.front());
      ctrl_jobs_.pop_front();
    }
    const bool track_busy = (job.kind != ControllerJob::Kind::RefreshBatch);
    if (track_busy) controller_busy_.store(true);
    RunControllerJob(job);
    if (track_busy) controller_busy_.store(false);
  }
}

void RemoteOpsEngine::RunControllerJob(const ControllerJob& job) {
  BatchSnapshot snap;
  if (job.kind == ControllerJob::Kind::Command) {
    snap.is_file_push = false;
    nlohmann::json body = {
        {"server_key", job.cmd_req.server_key},
        {"target_device_ids", job.cmd_req.target_device_ids},
        {"command", job.cmd_req.command},
        {"shell", job.cmd_req.shell},
        {"timeout_seconds", job.cmd_req.timeout_seconds},
        {"working_dir", job.cmd_req.working_dir},
    };
    long http_status = 0;
    std::string resp, err;
    if (!HttpJsonRequest(job.cmd_req.proxy, "POST",
                         job.cmd_req.server_url + "/v1/tasks/command", job.cmd_req.token,
                         body.dump(), 15L, http_status, resp, err)) {
      snap.error = err;
    } else {
      const auto parsed = nlohmann::json::parse(resp, nullptr, false);
      if (http_status == 200 && parsed.is_object() && parsed.value("ok", false)) {
        snap.ok = true;
        snap.batch_id = parsed.value("batch_id", "");
        snap.tasks = ParseTasksArray(parsed.value("tasks", nlohmann::json::array()));
        for (auto& t : snap.tasks) {
          t.batch_id = snap.batch_id;
          t.kind = "command";
        }
      } else {
        snap.error = parsed.is_object() ? parsed.value("error", "command_dispatch_failed")
                                        : "command_dispatch_failed";
      }
    }
  } else if (job.kind == ControllerJob::Kind::FilePush) {
    snap.is_file_push = true;
    const std::string filename =
        SanitizeFilename(PathToUtf8(job.file_req.local_file_path.filename()));
    long up_status = 0;
    std::string up_resp, up_err;
    if (!HttpUploadFile(job.file_req.proxy, job.file_req.server_url + "/v1/files/upload",
                        job.file_req.token, job.file_req.local_file_path, filename, up_status,
                        up_resp, up_err)) {
      snap.error = up_err;
    } else {
      const auto up_parsed = nlohmann::json::parse(up_resp, nullptr, false);
      if (up_status != 200 || !up_parsed.is_object() || !up_parsed.value("ok", false)) {
        snap.error = up_parsed.is_object() ? up_parsed.value("error", "upload_failed")
                                           : "upload_failed";
      } else {
        const std::string file_id = up_parsed.value("file_id", "");
        nlohmann::json push_body = {
            {"server_key", job.file_req.server_key},
            {"target_device_ids", job.file_req.target_device_ids},
            {"file_id", file_id},
            {"filename", filename},
            {"remote_dir", job.file_req.remote_dir},
            {"overwrite", job.file_req.overwrite},
        };
        long push_status = 0;
        std::string push_resp, push_err;
        if (!HttpJsonRequest(job.file_req.proxy, "POST",
                             job.file_req.server_url + "/v1/tasks/file-push", job.file_req.token,
                             push_body.dump(), 15L, push_status, push_resp, push_err)) {
          snap.error = push_err;
        } else {
          const auto push_parsed = nlohmann::json::parse(push_resp, nullptr, false);
          if (push_status == 200 && push_parsed.is_object() && push_parsed.value("ok", false)) {
            snap.ok = true;
            snap.batch_id = push_parsed.value("batch_id", "");
            snap.tasks = ParseTasksArray(push_parsed.value("tasks", nlohmann::json::array()));
            for (auto& t : snap.tasks) {
              t.batch_id = snap.batch_id;
              t.kind = "file_push";
            }
          } else {
            snap.error = push_parsed.is_object() ? push_parsed.value("error", "file_push_failed")
                                                 : "file_push_failed";
          }
        }
      }
    }
  } else {
    // RefreshBatch
    snap.is_file_push = job.is_file_push;
    snap.batch_id = job.batch_id;
    long http_status = 0;
    std::string resp, err;
    if (!HttpJsonRequest(job.proxy, "GET",
                         job.server_url + "/v1/tasks/batch/" + job.batch_id, job.token, "", 10L,
                         http_status, resp, err)) {
      snap.error = err;
    } else {
      const auto parsed = nlohmann::json::parse(resp, nullptr, false);
      if (http_status == 200 && parsed.is_object() && parsed.value("ok", false)) {
        snap.ok = true;
        snap.tasks = ParseTasksArray(parsed.value("tasks", nlohmann::json::array()));
      } else {
        snap.error = parsed.is_object() ? parsed.value("error", "batch_query_failed")
                                        : "batch_query_failed";
      }
    }
  }

  std::lock_guard lock(result_mutex_);
  snapshots_.push_back(std::move(snap));
}

}  // namespace crossdesk
