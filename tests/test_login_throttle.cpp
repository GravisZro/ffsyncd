// SPDX-License-Identifier: MPL-2.0

#include <chrono>
#include <cstdint>
#include <string_view>

#include "login_throttle.hpp"
#include "test_harness.hpp"

using namespace ffsync;

using Clock = LoginThrottle::Clock;

static Clock::time_point at_seconds(std::int64_t seconds) {
  return Clock::time_point{} + std::chrono::seconds{seconds};
}

SYNC_TEST(login_throttle, allows_attempts_below_threshold) {
  LoginThrottle throttle;
  const auto now = at_seconds(1000);

  CHECK(throttle.check("192.0.2.1", now).allowed);
  throttle.record_failure("192.0.2.1", now);
  CHECK(throttle.check("192.0.2.1", now).allowed);
  throttle.record_failure("192.0.2.1", now);
  CHECK(throttle.check("192.0.2.1", now).allowed);
}

SYNC_TEST(login_throttle, blocks_after_three_failures) {
  LoginThrottle throttle;
  const auto now = at_seconds(1000);

  throttle.record_failure("192.0.2.2", now);
  throttle.record_failure("192.0.2.2", now);
  throttle.record_failure("192.0.2.2", now);

  const auto decision = throttle.check("192.0.2.2", now);
  CHECK(!decision.allowed);
  CHECK_EQ(decision.retry_after, std::chrono::seconds{30});
}

SYNC_TEST(login_throttle, cooldown_grows_exponentially_and_is_capped) {
  LoginThrottle throttle;
  const auto now = at_seconds(2000);
  const std::string_view ip = "192.0.2.3";

  throttle.record_failure(ip, now);
  throttle.record_failure(ip, now);
  throttle.record_failure(ip, now);
  CHECK_EQ(throttle.check(ip, now).retry_after, std::chrono::seconds{30});

  throttle.record_failure(ip, now);
  CHECK_EQ(throttle.check(ip, now).retry_after, std::chrono::seconds{60});

  throttle.record_failure(ip, now);
  CHECK_EQ(throttle.check(ip, now).retry_after, std::chrono::seconds{120});

  for (int i = 0; i < 10; ++i) {
    throttle.record_failure(ip, now);
  }
  CHECK_EQ(throttle.check(ip, now).retry_after, LoginThrottle::kMaxCooldown);
}

SYNC_TEST(login_throttle, successful_login_clears_cooldown) {
  LoginThrottle throttle;
  const auto now = at_seconds(3000);
  const std::string_view ip = "192.0.2.4";

  throttle.record_failure(ip, now);
  throttle.record_failure(ip, now);
  throttle.record_failure(ip, now);
  CHECK(!throttle.check(ip, now).allowed);

  throttle.record_success(ip);
  CHECK(throttle.check(ip, now).allowed);

  throttle.record_failure(ip, now);
  CHECK(throttle.check(ip, now).allowed);
}

SYNC_TEST(login_throttle, cooldown_is_per_ip) {
  LoginThrottle throttle;
  const auto now = at_seconds(4000);

  throttle.record_failure("192.0.2.5", now);
  throttle.record_failure("192.0.2.5", now);
  throttle.record_failure("192.0.2.5", now);

  CHECK(!throttle.check("192.0.2.5", now).allowed);
  CHECK(throttle.check("192.0.2.6", now).allowed);
}

SYNC_TEST(login_throttle, empty_ip_uses_unknown_bucket) {
  LoginThrottle throttle;
  const auto now = at_seconds(5000);

  throttle.record_failure("", now);
  throttle.record_failure("", now);
  throttle.record_failure("", now);

  CHECK(!throttle.check("", now).allowed);
  CHECK(!throttle.check("unknown", now).allowed);
}

SYNC_TEST(login_throttle, table_size_is_bounded) {
  LoginThrottle throttle;
  const auto now = at_seconds(10000);
  for (std::size_t i = 0; i < LoginThrottle::kMaxEntries + 300; ++i) {
    throttle.record_failure("ip-" + std::to_string(i), now);
  }
  CHECK(throttle.size() <= LoginThrottle::kMaxEntries);
}
