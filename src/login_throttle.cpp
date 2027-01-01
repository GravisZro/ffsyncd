// SPDX-License-Identifier: MPL-2.0

#include "login_throttle.hpp"

#include <algorithm>
#include <utility>
#include <vector>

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
}

void LoginThrottle::prune_if_due(TimePoint now) const {
  if (now - m_last_prune < kPruneInterval) {
    return;
  }
  m_last_prune = now;
  prune(now);
}

// Keep the table bounded even when every entry is still blocked: drop entries
// that are not blocking anyone first, then evict a batch of the oldest entries.
void LoginThrottle::enforce_cap(TimePoint now) const {
  // Called before inserting a new entry; leave at least one free slot.
  if (m_entries.size() < kMaxEntries) {
    return;
  }
  for (auto iterator = m_entries.begin(); iterator != m_entries.end() && m_entries.size() >= kMaxEntries;) {
    if (iterator->second.blocked_until <= now) {
      iterator = m_entries.erase(iterator);
    } else {
      ++iterator;
    }
  }
  if (m_entries.size() < kMaxEntries) {
    return;
  }
  constexpr std::size_t kEvictBatch = 256;
  const std::size_t target = kMaxEntries > kEvictBatch ? kMaxEntries - kEvictBatch : 0;
  const std::size_t to_remove = m_entries.size() - target;
  using Iterator = std::unordered_map<std::string, Entry>::iterator;
  std::vector<std::pair<TimePoint, Iterator>> entries;
  entries.reserve(m_entries.size());
  for (auto iterator = m_entries.begin(); iterator != m_entries.end(); ++iterator) {
    entries.emplace_back(iterator->second.last_failure, iterator);
  }
  std::nth_element(entries.begin(), entries.begin() + static_cast<std::ptrdiff_t>(to_remove), entries.end(),
                   [](const auto &left, const auto &right) { return left.first < right.first; });
  for (std::size_t i = 0; i < to_remove; ++i) {
    m_entries.erase(entries[i].second);
  }
}

LoginThrottle::Decision LoginThrottle::check(std::string_view ip, TimePoint now) const {
  std::lock_guard lock(m_mutex);
  if (m_entries.size() >= kPruneThreshold) {
    prune_if_due(now);
  }
  const auto iterator = m_entries.find(key_for(ip));
  if (iterator == m_entries.end() || iterator->second.blocked_until <= now) {
    return {};
  }
  return Decision{.allowed = false, .retry_after = seconds_until(now, iterator->second.blocked_until)};
}

void LoginThrottle::record_failure(std::string_view ip, TimePoint now) {
  std::lock_guard lock(m_mutex);
  prune_if_due(now);
  const std::string key = key_for(ip);
  if (m_entries.find(key) == m_entries.end() && m_entries.size() >= kMaxEntries) {
    enforce_cap(now);
  }
  auto &entry = m_entries[key];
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

std::size_t LoginThrottle::size() const {
  std::lock_guard lock(m_mutex);
  return m_entries.size();
}

} // namespace ffsync
