#include "runtime/system_telemetry.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(__APPLE__)
#include <mach/mach.h>
#include <mach/mach_host.h>
#include <sys/statvfs.h>
#include <sys/sysctl.h>
#else
#include <sys/statvfs.h>
#endif

namespace crossdesk {
namespace {

constexpr double kBytesPerGiB = 1024.0 * 1024.0 * 1024.0;

double Round1(double v) {
  return std::round(v * 10.0) / 10.0;
}

#ifdef _WIN32
uint64_t FileTimeToUint64(const FILETIME& ft) {
  return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) |
         static_cast<uint64_t>(ft.dwLowDateTime);
}
#endif

}  // namespace

SystemTelemetryCollector::SystemTelemetryCollector() {
  // Capture an initial CPU baseline at startup so the first periodic sync
  // already has a valid delta without sleeping on any thread.
  std::lock_guard lock(mutex_);
  (void)SampleCpuLocked();
}

SystemTelemetry SystemTelemetryCollector::Sample() {
  SystemTelemetry out;
  {
    std::lock_guard lock(mutex_);
    out.cpu_percent = SampleCpuLocked();
  }
  SampleMemory(out);
  SampleDisk(out);
  return out;
}

double SystemTelemetryCollector::SampleCpuLocked() {
  uint64_t idle = 0;
  uint64_t total = 0;
#ifdef _WIN32
  FILETIME ft_idle{}, ft_kernel{}, ft_user{};
  if (!GetSystemTimes(&ft_idle, &ft_kernel, &ft_user)) return -1.0;
  idle = FileTimeToUint64(ft_idle);
  // On Windows, kernel time includes idle time.
  total = FileTimeToUint64(ft_kernel) + FileTimeToUint64(ft_user);
#elif defined(__APPLE__)
  host_cpu_load_info_data_t cpu_info{};
  mach_msg_type_number_t count = HOST_CPU_LOAD_INFO_COUNT;
  if (host_statistics(mach_host_self(), HOST_CPU_LOAD_INFO,
                      reinterpret_cast<host_info_t>(&cpu_info), &count) != KERN_SUCCESS) {
    return -1.0;
  }
  const uint64_t user = cpu_info.cpu_ticks[CPU_STATE_USER];
  const uint64_t sys = cpu_info.cpu_ticks[CPU_STATE_SYSTEM];
  const uint64_t nice = cpu_info.cpu_ticks[CPU_STATE_NICE];
  idle = cpu_info.cpu_ticks[CPU_STATE_IDLE];
  total = user + sys + nice + idle;
#else
  std::ifstream f("/proc/stat");
  std::string label;
  uint64_t u = 0, n = 0, s = 0, id = 0, io = 0, irq = 0, sirq = 0, st = 0;
  if (!(f >> label >> u >> n >> s >> id)) return -1.0;
  f >> io >> irq >> sirq >> st;
  idle = id + io;
  total = u + n + s + id + io + irq + sirq + st;
#endif

  if (!has_cpu_baseline_) {
    has_cpu_baseline_ = true;
    prev_idle_ticks_ = idle;
    prev_total_ticks_ = total;
    return -1.0;
  }
  const uint64_t delta_total = total >= prev_total_ticks_ ? (total - prev_total_ticks_) : 0;
  const uint64_t delta_idle = idle >= prev_idle_ticks_ ? (idle - prev_idle_ticks_) : 0;
  prev_idle_ticks_ = idle;
  prev_total_ticks_ = total;
  if (delta_total == 0) return 0.0;
  const double busy =
      delta_total > delta_idle ? static_cast<double>(delta_total - delta_idle) : 0.0;
  return Round1(std::clamp((busy / static_cast<double>(delta_total)) * 100.0, 0.0, 100.0));
}

void SystemTelemetryCollector::SampleMemory(SystemTelemetry& out) {
#ifdef _WIN32
  MEMORYSTATUSEX st{};
  st.dwLength = sizeof(st);
  if (!GlobalMemoryStatusEx(&st) || st.ullTotalPhys == 0) return;
  const double total_gb = static_cast<double>(st.ullTotalPhys) / kBytesPerGiB;
  const double used_bytes =
      st.ullTotalPhys >= st.ullAvailPhys ? static_cast<double>(st.ullTotalPhys - st.ullAvailPhys) : 0.0;
  const double used_gb = used_bytes / kBytesPerGiB;
  out.mem_total_gb = Round1(total_gb);
  out.mem_used_gb = Round1(used_gb);
  out.mem_percent = Round1(std::clamp((used_gb / total_gb) * 100.0, 0.0, 100.0));
#elif defined(__APPLE__)
  uint64_t total_bytes = 0;
  size_t len = sizeof(total_bytes);
  if (sysctlbyname("hw.memsize", &total_bytes, &len, nullptr, 0) != 0 || total_bytes == 0) return;
  vm_size_t page_size = 4096;
  host_page_size(mach_host_self(), &page_size);
  vm_statistics64_data_t vm{};
  mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
  if (host_statistics64(mach_host_self(), HOST_VM_INFO64,
                        reinterpret_cast<host_info64_t>(&vm), &count) != KERN_SUCCESS) {
    return;
  }
  const uint64_t used_pages = static_cast<uint64_t>(vm.active_count) +
                              static_cast<uint64_t>(vm.wire_count) +
                              static_cast<uint64_t>(vm.compressor_page_count);
  const double total_gb = static_cast<double>(total_bytes) / kBytesPerGiB;
  const double used_gb = std::min(total_gb, (static_cast<double>(used_pages) * page_size) / kBytesPerGiB);
  out.mem_total_gb = Round1(total_gb);
  out.mem_used_gb = Round1(used_gb);
  out.mem_percent = Round1(std::clamp((used_gb / total_gb) * 100.0, 0.0, 100.0));
#else
  std::ifstream f("/proc/meminfo");
  std::string line;
  uint64_t total_kb = 0, avail_kb = 0;
  while (std::getline(f, line)) {
    if (line.rfind("MemTotal:", 0) == 0) {
      std::istringstream iss(line.substr(9));
      iss >> total_kb;
    } else if (line.rfind("MemAvailable:", 0) == 0) {
      std::istringstream iss(line.substr(13));
      iss >> avail_kb;
    }
  }
  if (total_kb == 0) return;
  const double total_gb = static_cast<double>(total_kb) / (1024.0 * 1024.0);
  const double used_gb =
      total_kb >= avail_kb ? static_cast<double>(total_kb - avail_kb) / (1024.0 * 1024.0) : 0.0;
  out.mem_total_gb = Round1(total_gb);
  out.mem_used_gb = Round1(used_gb);
  out.mem_percent = Round1(std::clamp((used_gb / total_gb) * 100.0, 0.0, 100.0));
#endif
}

void SystemTelemetryCollector::SampleDisk(SystemTelemetry& out) {
#ifdef _WIN32
  wchar_t win_dir[MAX_PATH]{};
  wchar_t root[8] = L"C:\\";
  if (GetWindowsDirectoryW(win_dir, MAX_PATH) >= 2 && win_dir[1] == L':') {
    root[0] = win_dir[0];
    root[1] = L':';
    root[2] = L'\\';
    root[3] = L'\0';
  }
  ULARGE_INTEGER free_avail{}, total_bytes{}, total_free{};
  if (!GetDiskFreeSpaceExW(root, &free_avail, &total_bytes, &total_free) ||
      total_bytes.QuadPart == 0) {
    return;
  }
  out.disk_free_gb = Round1(static_cast<double>(free_avail.QuadPart) / kBytesPerGiB);
  out.disk_total_gb = Round1(static_cast<double>(total_bytes.QuadPart) / kBytesPerGiB);
#else
  struct statvfs st{};
  if (statvfs("/", &st) != 0 || st.f_blocks == 0) return;
  const double unit = static_cast<double>(st.f_frsize ? st.f_frsize : st.f_bsize);
  out.disk_free_gb = Round1((static_cast<double>(st.f_bavail) * unit) / kBytesPerGiB);
  out.disk_total_gb = Round1((static_cast<double>(st.f_blocks) * unit) / kBytesPerGiB);
#endif
}

std::string SystemTelemetryCollector::FormatSummary(double cpu_percent, double mem_percent,
                                                    double disk_free_gb, bool zh_locale,
                                                    int* warning_level_out) {
  int warn = 0;
  if ((mem_percent >= 92.0) || (disk_free_gb >= 0.0 && disk_free_gb <= 10.0)) {
    warn = 2;
  } else if ((mem_percent >= 85.0) || (disk_free_gb >= 0.0 && disk_free_gb <= 20.0)) {
    warn = 1;
  }
  if (warning_level_out) *warning_level_out = warn;

  std::string result;
  char buf[64]{};
  auto append_part = [&](const std::string& part) {
    if (!result.empty()) result += " · ";
    result += part;
  };
  if (cpu_percent >= 0.0) {
    std::snprintf(buf, sizeof(buf), "CPU %d%%", static_cast<int>(std::lround(cpu_percent)));
    append_part(buf);
  }
  if (mem_percent >= 0.0) {
    std::snprintf(buf, sizeof(buf), zh_locale ? "内存 %d%%" : "RAM %d%%",
                  static_cast<int>(std::lround(mem_percent)));
    append_part(buf);
  }
  if (disk_free_gb >= 0.0) {
    if (disk_free_gb >= 100.0) {
      std::snprintf(buf, sizeof(buf), zh_locale ? "盘余 %dG" : "Free %dG",
                    static_cast<int>(std::lround(disk_free_gb)));
    } else {
      std::snprintf(buf, sizeof(buf), zh_locale ? "盘余 %.0fG" : "Free %.0fG",
                    std::floor(disk_free_gb + 0.5));
    }
    append_part(buf);
  }
  return result;
}

std::string SystemTelemetryCollector::ShortVersionBadge(const std::string& raw_version) {
  if (raw_version.empty()) return {};
  std::string s = raw_version;
  while (!s.empty() && (s.front() == 'v' || s.front() == 'V' || s.front() == ' ')) s.erase(s.begin());
  const auto dash = s.find('-');
  if (dash != std::string::npos) s = s.substr(0, dash);
  if (s.empty()) return {};
  return "v" + s;
}

}  // namespace crossdesk
