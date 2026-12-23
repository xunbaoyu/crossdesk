#ifndef CROSSDESK_GUI_RUNTIME_SYSTEM_TELEMETRY_H_
#define CROSSDESK_GUI_RUNTIME_SYSTEM_TELEMETRY_H_

#include <cstdint>
#include <mutex>
#include <string>

namespace crossdesk {

struct SystemTelemetry {
  double cpu_percent = -1.0;
  double mem_percent = -1.0;
  double mem_used_gb = -1.0;
  double mem_total_gb = -1.0;
  double disk_free_gb = -1.0;
  double disk_total_gb = -1.0;
};

class SystemTelemetryCollector {
 public:
  SystemTelemetryCollector();
  // Lightweight snapshot; computes CPU usage as delta since previous Sample().
  SystemTelemetry Sample();

  // Formats a compact UI summary string and optional warning level:
  // 0 = normal, 1 = warning (mem >= 85% or disk <= 20 GB), 2 = critical (mem >= 92% or disk <= 10 GB).
  static std::string FormatSummary(double cpu_percent, double mem_percent,
                                   double disk_free_gb, bool zh_locale,
                                   int* warning_level_out = nullptr);

  // Extracts a short display badge such as "v1.7.15" from "1.7.15-20261223".
  static std::string ShortVersionBadge(const std::string& raw_version);

 private:
  double SampleCpuLocked();
  void SampleMemory(SystemTelemetry& out);
  void SampleDisk(SystemTelemetry& out);

  std::mutex mutex_;
  bool has_cpu_baseline_ = false;
  uint64_t prev_idle_ticks_ = 0;
  uint64_t prev_total_ticks_ = 0;
};

}  // namespace crossdesk

#endif  // CROSSDESK_GUI_RUNTIME_SYSTEM_TELEMETRY_H_
