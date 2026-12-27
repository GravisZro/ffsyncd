// SPDX-License-Identifier: MPL-2.0
//
// Sync timestamps and pagination offsets.
//
// A Sync timestamp is a count of milliseconds since the Unix epoch, quantised
// to 10 ms. It is rendered to clients as seconds with exactly two decimal
// places, which is what the storage protocol has always used.

#pragma once

#include <compare>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ffsync {

enum class Sorting { None, Newest, Oldest, Index };

class SyncTimestamp {
public:
  constexpr SyncTimestamp() = default;

  static SyncTimestamp from_milliseconds(std::uint64_t milliseconds);
  static SyncTimestamp from_seconds(double seconds);
  static std::expected<SyncTimestamp, std::string> from_i64(std::int64_t milliseconds);
  static std::expected<SyncTimestamp, std::string> from_header(std::string_view header);
  static std::expected<SyncTimestamp, std::string> from_rfc3339(std::string_view text);
  static SyncTimestamp now();
  static constexpr SyncTimestamp zero() { return SyncTimestamp(0); }

  [[nodiscard]] constexpr std::uint64_t millis() const { return m_milliseconds; }
  [[nodiscard]] constexpr std::int64_t as_i64() const { return static_cast<std::int64_t>(m_milliseconds); }
  [[nodiscard]] double as_seconds() const;
  [[nodiscard]] std::string as_header() const;
  [[nodiscard]] std::string as_rfc3339() const;

  friend constexpr auto operator<=>(const SyncTimestamp &, const SyncTimestamp &) = default;

private:
  explicit constexpr SyncTimestamp(std::uint64_t milliseconds) : m_milliseconds(milliseconds) {}

  std::uint64_t m_milliseconds = 0;
};

// Pagination token: either a bare numeric offset ("50") or a timestamp and a
// numeric offset ("676760:2").
struct Offset {
  std::optional<SyncTimestamp> timestamp;
  std::uint64_t offset = 0;

  [[nodiscard]] std::string to_string() const;
  static std::expected<Offset, std::string> parse(std::string_view text);

  friend bool operator==(const Offset &, const Offset &) = default;
};

// Encode the X-Weave-Next-Offset token for a page of BSOs. Mirrors the
// reference implementation: the numeric component skips rows sharing the last
// modified timestamp of the page so that pagination never repeats a row.
[[nodiscard]] std::optional<std::string> encode_next_offset(Sorting sort, std::uint64_t previous_offset,
                                                            std::optional<std::int64_t> previous_timestamp,
                                                            const std::vector<std::int64_t> &modified_timestamps);

} // namespace ffsync
