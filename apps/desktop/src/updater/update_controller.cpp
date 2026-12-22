#include "updater/update_controller.h"
#include "updater/update_platform.h"
#include "common/filesystem_utf8.h"
#include "common/private_file.h"
#include "rd_log.h"

#include <algorithm>
#include <array>
#include <nlohmann/json.hpp>
#include <stdexcept>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace crossdesk::updater {
namespace {
using namespace std::chrono_literals;
constexpr std::array<std::chrono::seconds, 5> kDownloadRetryDelays{1min, 5min, 15min, 30min, 6h};

constexpr bool kIsPortableBuild =
#if CROSSDESK_PORTABLE
    true;
#else
    false;
#endif

#if defined(_WIN32) && CROSSDESK_PORTABLE
std::string EscapePsSingleQuoted(const std::string& s) {
  std::string out;
  out.reserve(s.size() + 8);
  for (char c : s) {
    if (c == '\'') out += "''";
    else out += c;
  }
  return out;
}

void WritePortableUpdateScript(const fs::path& job, const fs::path& zip_path,
                               const fs::path& app_exe, unsigned long current_pid) {
  const std::string app_dir = PathUtf8(app_exe.parent_path());
  const std::string app_exe_utf8 = PathUtf8(app_exe);
  const std::string zip_utf8 = PathUtf8(zip_path);
  const std::string job_utf8 = PathUtf8(job);
  std::string ps;
  ps += "$ErrorActionPreference = 'Stop'\n";
  ps += "$AppExe = '" + EscapePsSingleQuoted(app_exe_utf8) + "'\n";
  ps += "$AppDir = '" + EscapePsSingleQuoted(app_dir) + "'\n";
  ps += "$ZipPath = '" + EscapePsSingleQuoted(zip_utf8) + "'\n";
  ps += "$JobDir = '" + EscapePsSingleQuoted(job_utf8) + "'\n";
  ps += "$PidToWait = " + std::to_string(current_pid) + "\n";
  ps += "$StageDir = Join-Path $JobDir 'staged'\n";
  ps += "$ResultPath = Join-Path $JobDir 'result.json'\n";
  ps += "function Write-Result($ok, $err) {\n";
  ps += "  $obj = @{ success = $ok; error = $err } | ConvertTo-Json -Compress\n";
  ps += "  [System.IO.File]::WriteAllText($ResultPath, $obj, [System.Text.UTF8Encoding]::new($false))\n";
  ps += "}\n";
  ps += "try {\n";
  ps += "  $deadline = (Get-Date).AddSeconds(45)\n";
  ps += "  while ((Get-Date) -lt $deadline) {\n";
  ps += "    $p = Get-Process -Id $PidToWait -ErrorAction SilentlyContinue\n";
  ps += "    if (-not $p) { break }\n";
  ps += "    Start-Sleep -Milliseconds 250\n";
  ps += "  }\n";
  ps += "  $ServiceStopped = $false\n";
  ps += "  try {\n";
  ps += "    $svcWmi = Get-CimInstance Win32_Service -Filter \"Name='CrossDeskService'\" -ErrorAction SilentlyContinue\n";
  ps += "    if ($svcWmi -and $svcWmi.PathName -and ($svcWmi.PathName.ToLowerInvariant().Contains($AppDir.ToLowerInvariant()))) {\n";
  ps += "      $svcObj = Get-Service -Name 'CrossDeskService' -ErrorAction SilentlyContinue\n";
  ps += "      if ($svcObj -and $svcObj.Status -ne 'Stopped') {\n";
  ps += "        Stop-Service -Name 'CrossDeskService' -Force -ErrorAction SilentlyContinue\n";
  ps += "        $svcObj.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20))\n";
  ps += "        $ServiceStopped = $true\n";
  ps += "      }\n";
  ps += "    }\n";
  ps += "  } catch {}\n";
  ps += "  Start-Sleep -Milliseconds 400\n";
  ps += "  if (Test-Path -LiteralPath $StageDir) { Remove-Item -LiteralPath $StageDir -Recurse -Force }\n";
  ps += "  Expand-Archive -LiteralPath $ZipPath -DestinationPath $StageDir -Force\n";
  ps += "  $exeFound = Get-ChildItem -LiteralPath $StageDir -Filter 'CrossDesk.exe' -Recurse -File | Select-Object -First 1\n";
  ps += "  if (-not $exeFound) { throw 'CrossDesk.exe not found in update archive' }\n";
  ps += "  $SrcRoot = $exeFound.DirectoryName\n";
  ps += "  $PreserveDirs = @('data', 'cache', 'logs', 'recent_servers', 'thumbnails')\n";
  ps += "  $PreserveFiles = @('config.ini', 'account_sync.json', 'deskhub.json', 'deskhub.json.window', 'server_identities.json')\n";
  ps += "  Get-ChildItem -LiteralPath $SrcRoot -Force | ForEach-Object {\n";
  ps += "    $name = $_.Name\n";
  ps += "    $lower = $name.ToLowerInvariant()\n";
  ps += "    if ($_.PSIsContainer -and ($PreserveDirs -contains $lower)) { return }\n";
  ps += "    if ((-not $_.PSIsContainer) -and (($PreserveFiles -contains $lower) -or $lower.StartsWith('secure_cache') -or $lower.EndsWith('.log'))) { return }\n";
  ps += "    $dest = Join-Path $AppDir $name\n";
  ps += "    for ($i = 0; $i -lt 12; $i++) {\n";
  ps += "      try {\n";
  ps += "        Copy-Item -LiteralPath $_.FullName -Destination $dest -Recurse -Force\n";
  ps += "        break\n";
  ps += "      } catch {\n";
  ps += "        if ($i -eq 11) { throw }\n";
  ps += "        Start-Sleep -Milliseconds 350\n";
  ps += "      }\n";
  ps += "    }\n";
  ps += "  }\n";
  ps += "  Write-Result $true ''\n";
  ps += "  Remove-Item -LiteralPath $StageDir -Recurse -Force -ErrorAction SilentlyContinue\n";
  ps += "  Remove-Item -LiteralPath $ZipPath -Force -ErrorAction SilentlyContinue\n";
  ps += "  if ($ServiceStopped) { Start-Service -Name 'CrossDeskService' -ErrorAction SilentlyContinue }\n";
  ps += "  Start-Process -FilePath $AppExe -WorkingDirectory $AppDir\n";
  ps += "} catch {\n";
  ps += "  Write-Result $false $_.Exception.Message\n";
  ps += "  if ($ServiceStopped) { Start-Service -Name 'CrossDeskService' -ErrorAction SilentlyContinue }\n";
  ps += "  Start-Process -FilePath $AppExe -WorkingDirectory $AppDir -ErrorAction SilentlyContinue\n";
  ps += "}\n";
  WriteText(job / "apply_portable_update.ps1", ps);
}
#endif

// Manual and automatic retries share one download. Only the verified file
// may be copied into a fresh installation job.
void PreparePackage(const fs::path& package, const Artifact& artifact, std::atomic<int>& progress,
                    std::atomic<bool>& verifying, const std::atomic<bool>& cancel,
                    const HttpProxyRoute& proxy) {
  private_file::EnsureDirectory(package.parent_path());
  if (fs::is_regular_file(fs::symlink_status(package))) {
    verifying = true;
    try {
      VerifyPackage(package, artifact);
      progress = 100;
      return;
    } catch (const std::exception&) {
      verifying = false;
    }
  }
  fs::remove(package);
  const auto partial = package.parent_path() / "package.partial";
  DownloadPackage(artifact, partial, progress, cancel, proxy,
                  {[&] { verifying = true; },
                   [](const std::string& message) { LOG_INFO("{}", message); }});
  fs::rename(partial, package);
}
}  // namespace

Controller::Controller(fs::path cache) : cache_(std::move(cache)) {
  // A previous result survives a restart. Incomplete jobs are never replayed.
  try {
    const auto previous = PathFromUtf8(ReadText(cache_ / "last-update", 32768));
    // Do not automatically repeat the same installation after a failed
    // restart (including a declined Windows authorization prompt).
    try {
      const auto request = nlohmann::json::parse(ReadText(previous / "request.json"));
      candidate_ = deferred_envelope_ = request.value("envelope", std::string{});
    } catch (const std::exception&) {}
    if (!fs::exists(previous / "result.json")) {
      state_ = State::Failed;
      error_ = "The previous update was interrupted. Download and retry.\n" + PathUtf8(previous);
      return;
    }
    const auto result = nlohmann::json::parse(ReadText(previous / "result.json"));
    if (!result.value("success", false)) {
      state_ = State::Failed;
      error_ = result.value("error", std::string("Update did not complete")) +
               "\n" + PathUtf8(previous);
    } else if (fs::exists(previous / "started")) {
      // Retire receipts confirmed by older clients too, before temporary
      // storage is cleaned by the OS and a successful update looks interrupted.
      fs::remove(cache_ / "last-update");
    }
  } catch (const std::exception&) {}
}
void Controller::ConfirmStartup() {
  try {
    const auto previous = PathFromUtf8(ReadText(cache_ / "last-update", 32768));
    const auto result = nlohmann::json::parse(ReadText(previous / "result.json"));
    if (!result.value("success", false)) return;
    const auto request = nlohmann::json::parse(ReadText(previous / "request.json"));
    const auto artifact = VerifyEnvelope(request.at("envelope").get<std::string>(), PublicKey(),
                                         PlatformKey(ExecutablePath(), kIsPortableBuild), "0.0.0");
    auto built = BuildVersion();
    if (!built.empty() && built[0] == 'v') built.erase(0, 1);
    if (artifact.version == built) {
      WriteText(previous / "started", "started\n");
      // Acknowledge the coordinator first. Successful startup no longer needs
      // a persistent pointer into a temporary job directory.
      fs::remove(cache_ / "last-update");
    }
  } catch (const std::exception&) {}
}
Controller::~Controller() {
  Cancel();
  if (pending_.valid()) {
    try {
      const auto prepared = pending_.get();
      if (!prepared.empty()) WriteText(prepared / "cancel", "cancel\n");
    } catch (const std::exception&) {}
  }
}
bool Controller::Supported() const {
  try {
    const bool key_or_private = PublicKey().empty() || PublicKey().size() == 64;
#if defined(_WIN32) && CROSSDESK_PORTABLE
    return key_or_private;
#else
    return key_or_private && SupportedInstallation(ExecutablePath());
#endif
  } catch (const std::exception&) { return false; }
}
bool Controller::Available(const std::string& envelope, const std::string& version) const {
  if (envelope.empty() || version.empty()) return false;
  if (checked_envelope_ != envelope) {
    checked_envelope_ = envelope;
    verified_version_.clear();
    try {
      const auto application = ExecutablePath();
      if (Supported())
        verified_version_ = VerifyEnvelope(envelope, PublicKey(),
                                           PlatformKey(application, kIsPortableBuild),
                                           BuildVersion()).version;
    } catch (const std::exception&) {}
  }
  return verified_version_ == version;
}
void Controller::Defer(const std::string& envelope) {
  deferred_envelope_ = envelope;
  idle_since_.reset();
}
bool Controller::ScheduleAutomatic(const std::string* envelope, AutomaticUpdate options,
                                   const std::function<HttpProxyRoute()>& proxy,
                                   Clock::time_point now) {
  const bool current = envelope && *envelope == candidate_;
  if (busy()) {
    if (downloading_in_background() && (!current || !options.download)) Cancel();
    if (installing_when_idle() && !cancel_ && (!current || !options.install || !options.idle)) {
      // Re-arm after interrupted downloads, but never prompt twice for the
      // same installation after the coordinator has requested authorization.
      if (state_ == State::Downloading) deferred_envelope_.clear();
      Cancel();
    }
    return false;
  }
  if (state_ == State::WaitingToRetry && (!options.download || !current)) Cancel();
  if (!envelope || envelope->empty() || state_ == State::Ready) {
    idle_since_.reset();
    return false;
  }
  if (!current) {
    if (state_ == State::Downloaded || (state_ == State::Failed && !candidate_.empty())) {
      state_ = State::Idle;
      error_.clear();
    }
    candidate_ = *envelope;
    idle_since_.reset();
  }
  // Starting a background job would dismiss a pending manual confirmation.
  if (state_ == State::Failed || options.confirming) return false;
  if (options.download && (state_ == State::Idle || state_ == State::WaitingToRetry)) {
    if (state_ == State::WaitingToRetry && now < deadline_) return false;
    Begin(Action::Download, *envelope, proxy());
    return false;
  }
  const bool scheduled = kSupportsIdleInstall && options.install &&
                         *envelope != deferred_envelope_;
  if (!scheduled || !options.idle) {
    idle_since_.reset();
    return scheduled;
  }
  if (!idle_since_) idle_since_ = now;
  if (now - *idle_since_ < std::chrono::minutes(5)) return true;
  Begin(Action::IdleInstall, *envelope, proxy());
  return false;
}
void Controller::Start(const std::string& envelope, HttpProxyRoute proxy) {
  if (!busy() && state_ != State::Ready)
    Begin(Action::ManualInstall, envelope, std::move(proxy));
}
void Controller::Begin(Action action, const std::string& envelope, HttpProxyRoute proxy) {
  if (action != Action::Download || state_ != State::WaitingToRetry) retry_step_ = 0;
  if (state_ != State::WaitingToRetry || candidate_ != envelope) progress_ = 0;
  candidate_ = envelope;
  action_ = action;
  idle_since_.reset();
  if (action != Action::Download) Defer(envelope);
  error_.clear();
  verifying_ = false;
  cancel_ = false;
  state_ = state_ == State::Downloaded ? State::Preparing : State::Downloading;
  job_.clear();
  try {
    pending_ = std::async(std::launch::async, [this, action, envelope, proxy = std::move(proxy)] {
      const auto application = ExecutablePath();
      if (!Supported()) throw std::runtime_error("Unsupported installation");
      const auto artifact = VerifyEnvelope(envelope, PublicKey(),
                                           PlatformKey(application, kIsPortableBuild), BuildVersion());
      const auto package = cache_ / "updates" / "package";
      PreparePackage(package, artifact, progress_, verifying_, cancel_, proxy);
      if (cancel_) throw std::runtime_error("Update cancelled");
      if (action == Action::Download) {
        return fs::path{};  // No request, helper, or system authorization.
      }
      const auto job = PrivateDirectory();
      try {
        WriteText(job / "request.json", nlohmann::json{
            {"application", PathUtf8(application)}, {"envelope", envelope},
            {"portable", kIsPortableBuild},
            {"restart_arguments", RestartArguments()}}.dump());
        CopyPackage(package, job / artifact.filename, artifact);
        verifying_ = false;
        if (cancel_) throw std::runtime_error("Update cancelled");
#if defined(_WIN32) && CROSSDESK_PORTABLE
        WritePortableUpdateScript(job, job / artifact.filename, application, GetCurrentProcessId());
        WriteText(job / "ready", "ready\n");
        return job;
#else
        // Relocate the coordinator so package installation can replace the
        // installed helper too. Its crypto/runtime dependencies are static.
        const auto helper = job / HelperPath(application).filename();
        fs::copy_file(HelperPath(application), helper);
        fs::permissions(helper, fs::perms::owner_all);
        if (cancel_) throw std::runtime_error("Update cancelled");
        Launch(helper, {"--coordinate", PathUtf8(job)});
        return job;
#endif
      } catch (...) {
        // Only this freshly created directory is owned by this worker.
        std::error_code ignored;
        fs::remove_all(job, ignored);
        throw;
      }
    });
  } catch (const std::exception& exception) {
    error_ = exception.what();
    state_ = State::Failed;
  }
}
bool Controller::Poll(bool allow_commit, Clock::time_point now) {
  try {
    if (pending_.valid()) {
      if (pending_.wait_for(std::chrono::seconds(0)) != std::future_status::ready)
        return false;
      try {
        job_ = pending_.get();
      } catch (const TransientDownloadError& failure) {
        // Never repeat an installation or an authorization prompt.
        if (cancel_ || action_ != Action::Download) throw;
        const auto delay = std::max(kDownloadRetryDelays[retry_step_], failure.retry_after);
        if (delay > std::chrono::duration_cast<std::chrono::seconds>(Clock::time_point::max() - now))
          throw;
        deadline_ = now + delay;
        LOG_WARN("Background update at {}%: {}. Retrying in {} seconds",
                 progress(), failure.what(), delay.count());
        if (retry_step_ + 1 < kDownloadRetryDelays.size()) ++retry_step_;
        error_ = failure.what();
        state_ = State::WaitingToRetry;
        return false;
      }
      if (action_ == Action::Download) {
        state_ = cancel_ ? State::Idle : State::Downloaded;
        return false;
      }
      // POSIX readiness includes the system authorization dialog and staging
      // the verified package; keep the GUI available while the user approves.
      deadline_ = now + 5min;
      state_ = State::Preparing;
    }
    if (state_ != State::Preparing) return false;
    if (cancel_) throw std::runtime_error("Update cancelled");
    if (fs::exists(job_ / "result.json")) {
      const auto result = nlohmann::json::parse(ReadText(job_ / "result.json"));
      throw std::runtime_error(result.value("error", std::string("Update preparation failed")));
    }
    if (allow_commit && fs::exists(job_ / "ready")) {
      WriteText(cache_ / "last-update", PathUtf8(job_));
      WriteText(job_ / "commit", "install\n");
#if defined(_WIN32) && CROSSDESK_PORTABLE
      const fs::path script = job_ / "apply_portable_update.ps1";
      fs::path ps_exe = L"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
      if (!fs::exists(ps_exe)) ps_exe = L"powershell.exe";
      Launch(ps_exe, {"-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
                      "-ExecutionPolicy", "Bypass", "-File", PathUtf8(script)});
#endif
      state_ = State::Ready;
      // Cache cleanup must not turn a committed installation into a failure.
      try {
        const auto directory = cache_ / "updates";
        if (fs::exists(directory)) {
          private_file::EnsureDirectory(directory);
          fs::remove(directory / "package");
        }
      } catch (const std::exception&) {}
      return true;
    }
    if (now >= deadline_)
      throw std::runtime_error("Update helper did not become ready");
  } catch (const std::exception& exception) {
    const bool cancelled = cancel_.load();
    if (!cancelled) LOG_WARN("Update failed at {}%: {}", progress(), exception.what());
    if (state_ == State::Preparing) Cancel();
    error_ = exception.what();
    state_ = cancelled ? State::Idle : State::Failed;
    if (cancelled) error_.clear();
  }
  return false;
}
void Controller::Cancel() {
  cancel_ = true;
  if (state_ == State::WaitingToRetry) {
    state_ = State::Idle;
    error_.clear();
  }
  if (state_ == State::Preparing && !job_.empty()) {
    try { WriteText(job_ / "cancel", "cancel\n"); } catch (const std::exception&) {}
  }
}
}  // namespace crossdesk::updater
