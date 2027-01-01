// SPDX-License-Identifier: MPL-2.0

#include "login_throttle.hpp"

#include <algorithm>

namespace ffsync {

std::string LoginThrottle::key_for(std::string_view ip) {
  return ip.empty() ? std::string("unknown") : std::string(ip);
}

std::chrono::seconds LoginThrottle::cooldown_for(std::size_t failures) {
  if (failures < kFailureThreshold) {
    return std::chrono::seconds{0};
  }
  auto cooldown = kBaseCooldown;
  for (std::size_t i = kFailureThreshold; i < failures && cooldown < kMaxCooldown; ++i) {
    cooldown *= 2;
  }
  return std::min(cooldown, kMaxCooldown);
}

std::chrono::seconds LoginThrottle::seconds_until(TimePoint now, TimePoint until) {
  if (until <= now) {
    return std::chrono::seconds{0};
  }
  const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(until - now);
  const auto seconds = (remaining.count() + 999) / 1000;
  return std::chrono::seconds{seconds > 0 ? seconds : 1};
}

void LoginThrottle::prune(TimePoint now) const {
  for (auto iterator = m_entries.begin(); iterator != m_entries.end();) {
    if (now - iterator->second.last_failure > kEntryLifetime) {
      iterator = m_entries.erase(iterator);
    } else {
      ++iterator;
    }
  }
  // Even when every entry is still within its lifetime, keep the table bounded by
  // dropping entries that are not currently blocking anyone.
  for (auto iterator = m_entries.begin(); m_entries.size() >= kMaxEntries && iterator != m_entries.end();) {
    if (iterator->second.blocked_until <= now) {
      iterator = m_entries.erase(iterator);
    } else {
      ++iterator;
    }
  }
}

LoginThrottle::Decision LoginThrottle::check(std::string_view ip, TimePoint now) const {
  std::lock_guard lock(m_mutex);
  if (m_entries.size() >= kPruneThreshold) {
    prune(now);
  }
  const auto iterator = m_entries.find(key_for(ip));
  if (iterator == m_entries.end() || iterator->second.blocked_until <= now) {
    return {};
  }
  return Decision{.allowed = false, .retry_after = seconds_until(now, iterator->second.blocked_until)};
}

void LoginThrottle::record_failure(std::string_view ip, TimePoint now) {
  std::lock_guard lock(m_mutex);
  prune(now);
  auto &entry = m_entries[key_for(ip)];
  ++entry.failures;
  entry.last_failure = now;
  if (entry.failures >= kFailureThreshold) {
    entry.blocked_until = now + cooldown_for(entry.failures);
  }
}

void LoginThrottle::record_success(std::string_view ip) {
  std::lock_guard lock(m_mutex);
  m_entries.erase(key_for(ip));
}

} // namespace ffsync
