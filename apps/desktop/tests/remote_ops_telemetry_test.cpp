#include "runtime/remote_ops.h"
#include "runtime/system_telemetry.h"

#include <iostream>
#include <string>
#include <thread>

namespace {

bool Expect(const std::string& label, bool cond) {
  if (cond) return true;
  std::cerr << "FAIL: " << label << "\n";
  return false;
}

}  // namespace

int main() {
  bool ok = true;

  // 1. Telemetry collector
  crossdesk::SystemTelemetryCollector collector;
  std::this_thread::sleep_for(std::chrono::milliseconds(40));
  const auto tele = collector.Sample();
  ok &= Expect("cpu_percent in [0, 100]", tele.cpu_percent >= 0.0 && tele.cpu_percent <= 100.0);
  ok &= Expect("mem_total_gb > 0", tele.mem_total_gb > 0.0);
  ok &= Expect("mem_percent in [0, 100]", tele.mem_percent >= 0.0 && tele.mem_percent <= 100.0);
  ok &= Expect("disk_total_gb > 0", tele.disk_total_gb > 0.0);
  ok &= Expect("disk_free_gb >= 0", tele.disk_free_gb >= 0.0);

  int warn = -1;
  const auto s_normal =
      crossdesk::SystemTelemetryCollector::FormatSummary(12.4, 43.2, 88.4, true, &warn);
  ok &= Expect("normal summary format", s_normal == "CPU 12% · 内存 43% · 盘余 88G" && warn == 0);

  const auto s_amber =
      crossdesk::SystemTelemetryCollector::FormatSummary(50.0, 86.0, 40.0, true, &warn);
  ok &= Expect("amber warning at mem>=85%", warn == 1 && !s_amber.empty());

  const auto s_red =
      crossdesk::SystemTelemetryCollector::FormatSummary(50.0, 40.0, 8.5, false, &warn);
  ok &= Expect("red critical at disk<=10G", warn == 2 && s_red.find("Free 9G") != std::string::npos);

  ok &= Expect("short version badge strips date",
               crossdesk::SystemTelemetryCollector::ShortVersionBadge("1.7.15-20261223") == "v1.7.15");
  ok &= Expect("short version badge handles v prefix",
               crossdesk::SystemTelemetryCollector::ShortVersionBadge("v1.7.14-20261223") == "v1.7.14");

  // 2. RemoteOpsEngine filename sanitization & URL encoding
  ok &= Expect("sanitize strips traversal",
               crossdesk::RemoteOpsEngine::SanitizeFilename("../../etc/passwd") == "passwd");
  ok &= Expect("sanitize strips windows path",
               crossdesk::RemoteOpsEngine::SanitizeFilename("C:\\Users\\a\\price_list.xlsx") == "price_list.xlsx");
  ok &= Expect("urlencode handles spaces",
               crossdesk::RemoteOpsEngine::UrlEncode("hello world.txt") == "hello%20world.txt");

  // 3. RemoteOpsEngine local command execution (stdout, stderr, exit code, UTF-8, timeout)
#ifdef _WIN32
  const auto r_ok = crossdesk::RemoteOpsEngine::ExecuteCommandLocal(
      "powershell", "Write-Output 'CrossDesk中文测试'", "", 10);
  ok &= Expect("win ps stdout utf8",
               r_ok.status == "succeeded" && r_ok.exit_code == 0 &&
                   r_ok.stdout_text.find("CrossDesk中文测试") != std::string::npos);
  const auto r_fail = crossdesk::RemoteOpsEngine::ExecuteCommandLocal(
      "cmd", "echo err_msg 1>&2 & exit /b 7", "", 10);
  ok &= Expect("win cmd exit code and stderr",
               r_fail.status == "failed" && r_fail.exit_code == 7 &&
                   r_fail.stderr_text.find("err_msg") != std::string::npos);
  const auto r_to = crossdesk::RemoteOpsEngine::ExecuteCommandLocal(
      "powershell", "Start-Sleep -Seconds 5", "", 1);
  ok &= Expect("win timeout kills process", r_to.status == "timeout");
#else
  const auto r_ok = crossdesk::RemoteOpsEngine::ExecuteCommandLocal(
      "sh", "printf 'CrossDesk中文测试\\n'", "", 10);
  ok &= Expect("posix sh stdout utf8",
               r_ok.status == "succeeded" && r_ok.exit_code == 0 &&
                   r_ok.stdout_text.find("CrossDesk中文测试") != std::string::npos);
  const auto r_fail = crossdesk::RemoteOpsEngine::ExecuteCommandLocal(
      "sh", "echo err_msg >&2; exit 7", "", 10);
  ok &= Expect("posix sh exit code and stderr",
               r_fail.status == "failed" && r_fail.exit_code == 7 &&
                   r_fail.stderr_text.find("err_msg") != std::string::npos);
  const auto r_to = crossdesk::RemoteOpsEngine::ExecuteCommandLocal(
      "sh", "sleep 5", "", 1);
  ok &= Expect("posix sh timeout kills process", r_to.status == "timeout");
#endif

  if (ok) {
    std::cout << "remote_ops_telemetry_test passed.\n";
    return 0;
  }
  return 1;
}
