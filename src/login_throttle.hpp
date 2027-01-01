// SPDX-License-Identifier: MPL-2.0
//
// Per-client-IP login failure throttling.

#pragma once

#include <chrono>
#include <cstddef>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

namespace ffsync {

class LoginThrottle {
public:
  using Clock = std::chrono::steady_clock;
  using TimePoint = Clock::time_point;

  struct Decision {
    bool allowed = true;
    std::chrono::seconds retry_after{0};
  };

  static constexpr std::size_t kFailureThreshold = 3;
  static constexpr std::chrono::seconds kBaseCooldown{30};
  static constexpr std::chrono::seconds kMaxCooldown{3600};
  static constexpr std::chrono::hours kEntryLifetime{24};
  // Start pruning once the table reaches this size, and never let it grow past
  // kMaxEntries (entries that are not blocking anyone are dropped first).
  static constexpr std::size_t kPruneThreshold = 1024;
  static constexpr std::size_t kMaxEntries = 65536;
  static constexpr std::chrono::seconds kPruneInterval{30};

  [[nodiscard]] Decision check(std::string_view ip, TimePoint now) const;
  void record_failure(std::string_view ip, TimePoint now);
  void record_success(std::string_view ip);
  [[nodiscard]] std::size_t size() const;

private:
  struct Entry {
    std::size_t failures = 0;
    TimePoint blocked_until{};
    TimePoint last_failure{};
  };

  [[nodiscard]] static std::string key_for(std::string_view ip);
  [[nodiscard]] static std::chrono::seconds cooldown_for(std::size_t failures);
  [[nodiscard]] static std::chrono::seconds seconds_until(TimePoint now, TimePoint until);
  void prune(TimePoint now) const;
  void prune_if_due(TimePoint now) const;
  void enforce_cap(TimePoint now) const;

  mutable std::mutex m_mutex;
  mutable std::unordered_map<std::string, Entry> m_entries;
  mutable TimePoint m_last_prune{};
};

} // namespace ffsync
