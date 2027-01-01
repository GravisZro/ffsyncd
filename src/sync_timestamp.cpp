// SPDX-License-Identifier: MPL-2.0

#include "sync_timestamp.hpp"

#include <array>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <limits>

namespace ffsync {

static constexpr std::uint64_t kQuantum = 10;

static std::uint64_t quantise(std::uint64_t milliseconds) { return milliseconds - (milliseconds % kQuantum); }

// Accept only plain decimal seconds (optionally negative); rejects "1e3", "inf",
// "nan" and trailing junk that std::from_chars would otherwise accept.
static bool is_decimal_seconds(std::string_view text) {
  std::size_t position = 0;
  if (position < text.size() && text[position] == '-') {
    ++position;
  }
  const std::size_t integer_start = position;
  while (position < text.size() && text[position] >= '0' && text[position] <= '9') {
    ++position;
  }
  if (position == integer_start) {
    return false;
  }
  if (position < text.size() && text[position] == '.') {
    ++position;
    const std::size_t fraction_start = position;
    while (position < text.size() && text[position] >= '0' && text[position] <= '9') {
      ++position;
    }
    if (position == fraction_start) {
      return false;
    }
  }
  return position == text.size();
}

static std::string format_header(std::uint64_t milliseconds) {
  // Two decimal places of seconds since the epoch, exactly as the reference
  // server renders X-Last-Modified.
  std::array<char, 64> buffer{};
  const auto written = std::snprintf(buffer.data(), buffer.size(), "%.2f", static_cast<double>(milliseconds) / 1000.0);
  if (written < 0) {
    return {};
  }
  return std::string(buffer.data(), static_cast<std::size_t>(written));
}

SyncTimestamp SyncTimestamp::from_milliseconds(std::uint64_t milliseconds) {
  return SyncTimestamp(quantise(milliseconds));
}

SyncTimestamp SyncTimestamp::from_seconds(double seconds) {
  if (!std::isfinite(seconds) || seconds < 0.0) {
    return SyncTimestamp::zero();
  }
  constexpr double kMaxMilliseconds = static_cast<double>(std::numeric_limits<std::uint64_t>::max());
  const double milliseconds = seconds * 1000.0;
  if (milliseconds >= kMaxMilliseconds) {
    return SyncTimestamp(quantise(std::numeric_limits<std::uint64_t>::max()));
  }
  return from_milliseconds(static_cast<std::uint64_t>(milliseconds));
}

std::expected<SyncTimestamp, std::string> SyncTimestamp::from_i64(std::int64_t milliseconds) {
  if (milliseconds < 0) {
    return std::unexpected("Invalid modified i64 (< 0)");
  }
  return from_milliseconds(static_cast<std::uint64_t>(milliseconds));
}

std::expected<SyncTimestamp, std::string> SyncTimestamp::from_header(std::string_view header) {
  if (!is_decimal_seconds(header)) {
    return std::unexpected("Invalid value");
  }
  double seconds = 0.0;
  const auto *begin = header.data();
  const auto *end = header.data() + header.size();
  const auto result = std::from_chars(begin, end, seconds);
  if (result.ec != std::errc{} || result.ptr != end || !std::isfinite(seconds)) {
    return std::unexpected("Invalid value");
  }
  constexpr double kMaxSeconds = static_cast<double>(std::numeric_limits<std::uint64_t>::max() / 1000U);
  if (seconds < 0.0 || seconds > kMaxSeconds) {
    return std::unexpected("Invalid value");
  }
  return from_seconds(seconds);
}

SyncTimestamp SyncTimestamp::now() {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
  return from_milliseconds(static_cast<std::uint64_t>(milliseconds));
}

double SyncTimestamp::as_seconds() const { return static_cast<double>(m_milliseconds) / 1000.0; }

std::string SyncTimestamp::as_header() const { return format_header(m_milliseconds); }

std::string SyncTimestamp::as_rfc3339() const {
  const std::time_t seconds = static_cast<std::time_t>(m_milliseconds / 1000U);
  const auto millis = static_cast<unsigned>(m_milliseconds % 1000U);

  std::tm utc{};
  if (::gmtime_r(&seconds, &utc) == nullptr) {
    return {};
  }

  std::array<char, 64> buffer{};
  const auto written =
      std::snprintf(buffer.data(), buffer.size(), "%04d-%02d-%02dT%02d:%02d:%02d.%03u000000Z", utc.tm_year + 1900,
                    utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min, utc.tm_sec, millis);
  if (written < 0) {
    return {};
  }
  return std::string(buffer.data(), static_cast<std::size_t>(written));
}

std::expected<SyncTimestamp, std::string> SyncTimestamp::from_rfc3339(std::string_view text) {
  int year = 0;
  int month = 0;
  int day = 0;
  int hour = 0;
  int minute = 0;
  int second = 0;
  int consumed = 0;
  const std::string input(text);
  if (std::sscanf(input.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d%n", &year, &month, &day, &hour, &minute, &second,
                  &consumed) != 6) {
    return std::unexpected("Invalid TIMESTAMP");
  }

  std::size_t position = static_cast<std::size_t>(consumed);
  std::uint64_t milliseconds = 0;
  if (position < input.size() && input[position] == '.') {
    ++position;
    std::size_t digits = 0;
    std::uint64_t fraction = 0;
    while (position < input.size() && input[position] >= '0' && input[position] <= '9') {
      if (digits < 3) {
        fraction = fraction * 10 + static_cast<std::uint64_t>(input[position] - '0');
      }
      ++digits;
      ++position;
    }
    if (digits == 0) {
      return std::unexpected("Invalid TIMESTAMP");
    }
    while (digits < 3) {
      fraction *= 10;
      ++digits;
    }
    milliseconds = fraction;
  }

  int offset_seconds = 0;
  if (position < input.size() && (input[position] == 'Z' || input[position] == 'z')) {
    ++position;
  } else if (position < input.size() && (input[position] == '+' || input[position] == '-')) {
    const int sign = input[position] == '-' ? -1 : 1;
    ++position;
    int offset_hours = 0;
    int offset_minutes = 0;
    if (position + 5 > input.size() ||
        std::sscanf(input.c_str() + position, "%2d:%2d", &offset_hours, &offset_minutes) != 2) {
      return std::unexpected("Invalid TIMESTAMP");
    }
    if (offset_hours > 23 || offset_minutes > 59) {
      return std::unexpected("Invalid TIMESTAMP");
    }
    position += 5;
    offset_seconds = sign * (offset_hours * 3600 + offset_minutes * 60);
  } else {
    return std::unexpected("Invalid TIMESTAMP");
  }

  if (position != input.size()) {
    return std::unexpected("Invalid TIMESTAMP");
  }
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour < 0 || hour > 23 || minute < 0 || minute > 59 ||
      second < 0 || second > 60) {
    return std::unexpected("Invalid TIMESTAMP");
  }

  std::tm utc{};
  utc.tm_year = year - 1900;
  utc.tm_mon = month - 1;
  utc.tm_mday = day;
  utc.tm_hour = hour;
  utc.tm_min = minute;
  utc.tm_sec = second;
  const int input_year = utc.tm_year;
  const int input_month = utc.tm_mon;
  const int input_day = utc.tm_mday;
  const int input_hour = utc.tm_hour;
  const int input_minute = utc.tm_min;
  const std::time_t seconds = ::timegm(&utc);
  if (seconds < 0) {
    return std::unexpected("Invalid TIMESTAMP");
  }

  // timegm() normalises out-of-range fields (e.g. February 31 becomes March 2);
  // reject anything that did not survive the round trip.
  std::tm normalized{};
  if (::gmtime_r(&seconds, &normalized) == nullptr || normalized.tm_year != input_year ||
      normalized.tm_mon != input_month || normalized.tm_mday != input_day || normalized.tm_hour != input_hour ||
      normalized.tm_min != input_minute) {
    return std::unexpected("Invalid TIMESTAMP");
  }

  const std::int64_t total_seconds = static_cast<std::int64_t>(seconds) - static_cast<std::int64_t>(offset_seconds);
  if (total_seconds < 0) {
    return std::unexpected("Invalid TIMESTAMP");
  }
  return from_milliseconds(static_cast<std::uint64_t>(total_seconds) * 1000U + milliseconds);
}

std::string Offset::to_string() const {
  if (!timestamp.has_value()) {
    return std::to_string(offset);
  }
  return std::to_string(timestamp->as_i64()) + ":" + std::to_string(offset);
}

std::expected<Offset, std::string> Offset::parse(std::string_view text) {
  const auto colon = text.find(':');
  if (colon == std::string_view::npos) {
    std::uint64_t value = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
    if (result.ec != std::errc{} || result.ptr != text.data() + text.size()) {
      return std::unexpected("Invalid offset");
    }
    return Offset{.timestamp = std::nullopt, .offset = value};
  }

  const auto timestamp_text = text.substr(0, colon);
  const auto offset_text = text.substr(colon + 1);

  std::uint64_t timestamp_millis = 0;
  auto result = std::from_chars(timestamp_text.data(), timestamp_text.data() + timestamp_text.size(), timestamp_millis);
  if (result.ec != std::errc{} || result.ptr != timestamp_text.data() + timestamp_text.size()) {
    return std::unexpected("Invalid offset");
  }

  std::uint64_t value = 0;
  result = std::from_chars(offset_text.data(), offset_text.data() + offset_text.size(), value);
  if (result.ec != std::errc{} || result.ptr != offset_text.data() + offset_text.size()) {
    return std::unexpected("Invalid offset");
  }

  return Offset{.timestamp = SyncTimestamp::from_milliseconds(timestamp_millis), .offset = value};
}

std::optional<std::string> encode_next_offset(Sorting sort, std::uint64_t previous_offset,
                                              std::optional<std::int64_t> previous_timestamp,
                                              const std::vector<std::int64_t> &modified_timestamps) {
  if (sort == Sorting::Index) {
    return std::to_string(previous_offset + modified_timestamps.size());
  }

  // An empty page resumes where it began; a plain numeric offset is invalid
  // for a timestamp-ordered sort.
  if (modified_timestamps.empty()) {
    if (!previous_timestamp.has_value()) {
      return std::nullopt;
    }
    return Offset{.timestamp = SyncTimestamp::from_milliseconds(static_cast<std::uint64_t>(*previous_timestamp)),
                  .offset = previous_offset}
        .to_string();
  }

  const std::int64_t bound = modified_timestamps.back();
  std::size_t skip = 1;
  for (std::size_t i = modified_timestamps.size() - 1; i > 0; --i) {
    if (modified_timestamps[i - 1] != bound) {
      break;
    }
    ++skip;
  }
  if (skip == modified_timestamps.size() && previous_timestamp == bound) {
    skip += static_cast<std::size_t>(previous_offset);
  }

  return Offset{.timestamp = SyncTimestamp::from_milliseconds(static_cast<std::uint64_t>(bound)),
                .offset = static_cast<std::uint64_t>(skip)}
      .to_string();
}

} // namespace ffsync
