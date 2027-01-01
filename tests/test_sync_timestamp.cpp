// SPDX-License-Identifier: MPL-2.0

#include <cstdint>
#include <string>
#include <vector>

#include "sync_timestamp.hpp"
#include "test_harness.hpp"

using namespace ffsync;

SYNC_TEST(sync_timestamp, quantises_to_ten_milliseconds) {
  const auto timestamp = SyncTimestamp::from_milliseconds(1234);
  CHECK_EQ(timestamp.millis(), std::uint64_t{1230});
  CHECK_EQ(timestamp.as_i64(), std::int64_t{1230});
  CHECK_EQ(timestamp.as_seconds(), 1.23);
}

SYNC_TEST(sync_timestamp, header_formatting_and_parsing) {
  const auto timestamp = SyncTimestamp::from_milliseconds(676760);
  CHECK_EQ(timestamp.as_header(), "676.76");

  auto parsed = SyncTimestamp::from_header("676.76");
  CHECK(parsed.has_value());
  CHECK_EQ(parsed->millis(), timestamp.millis());

  CHECK(!SyncTimestamp::from_header("quux").has_value());
  CHECK(!SyncTimestamp::from_header("-1").has_value());
  CHECK(!SyncTimestamp::from_header("nan").has_value());
}

SYNC_TEST(sync_timestamp, rfc3339_matches_reference_vectors) {
  // A Spanner CURRENT_TIMESTAMP and Sync's two-decimal rendering of it.
  const std::string spanner = "2020-06-02T23:58:40.347847393Z";
  const std::string sync = "2020-06-02T23:58:40.340000000Z";

  auto parsed = SyncTimestamp::from_rfc3339(spanner);
  CHECK(parsed.has_value());
  CHECK_EQ(parsed->as_rfc3339(), sync);
  CHECK_EQ(parsed->as_seconds(), 1591142320.34);

  auto parsed_sync = SyncTimestamp::from_rfc3339(sync);
  CHECK(parsed_sync.has_value());
  CHECK_EQ(parsed_sync->as_rfc3339(), sync);

  // Offset timestamps are normalised to UTC.
  auto offset = SyncTimestamp::from_rfc3339("2020-06-02T16:58:40.347-07:00");
  CHECK(offset.has_value());
  CHECK_EQ(offset->as_rfc3339(), sync);

  CHECK(!SyncTimestamp::from_rfc3339("not a timestamp").has_value());
}

SYNC_TEST(sync_timestamp, rfc3339_rejects_impossible_values) {
  CHECK(!SyncTimestamp::from_rfc3339("2024-02-31T00:00:00Z").has_value());
  CHECK(!SyncTimestamp::from_rfc3339("2024-13-01T00:00:00Z").has_value());
  CHECK(!SyncTimestamp::from_rfc3339("2024-01-01T00:00:00+99:99").has_value());
  CHECK(!SyncTimestamp::from_rfc3339("2024-01-01T00:00:00+01:99").has_value());
}

SYNC_TEST(sync_timestamp, header_rejects_non_decimal_notation) {
  CHECK(!SyncTimestamp::from_header("1e3").has_value());
  CHECK(!SyncTimestamp::from_header("+1.5").has_value());
  CHECK(!SyncTimestamp::from_header("1.").has_value());
  CHECK(!SyncTimestamp::from_header(" 1").has_value());
  CHECK(!SyncTimestamp::from_header("1.5x").has_value());
  CHECK(SyncTimestamp::from_header("1.5").has_value());
}

SYNC_TEST(sync_timestamp, from_i64_rejects_negative) {
  CHECK(!SyncTimestamp::from_i64(-1).has_value());
  auto zero = SyncTimestamp::from_i64(0);
  CHECK(zero.has_value());
  CHECK_EQ(zero->millis(), std::uint64_t{0});
}

SYNC_TEST(sync_timestamp, offset_roundtrip) {
  Offset plain{.timestamp = std::nullopt, .offset = 50};
  CHECK_EQ(plain.to_string(), "50");
  auto parsed_plain = Offset::parse("50");
  CHECK(parsed_plain.has_value());
  CHECK_EQ(parsed_plain->to_string(), "50");

  Offset bounded{.timestamp = SyncTimestamp::from_milliseconds(676760), .offset = 2};
  CHECK_EQ(bounded.to_string(), "676760:2");
  auto parsed_bounded = Offset::parse("676760:2");
  CHECK(parsed_bounded.has_value());
  CHECK_EQ(parsed_bounded->to_string(), "676760:2");

  CHECK(!Offset::parse("quux").has_value());
  CHECK(!Offset::parse("wibble:buzz").has_value());
}

SYNC_TEST(sync_timestamp, encode_next_offset_reference_cases) {
  CHECK_EQ(encode_next_offset(Sorting::Index, 50, std::nullopt, {19, 83, 747}), std::optional<std::string>("53"));

  CHECK_EQ(encode_next_offset(Sorting::Newest, 42, 9000, {}), std::optional<std::string>("9000:42"));
  CHECK_EQ(encode_next_offset(Sorting::Newest, 42, std::nullopt, {}), std::optional<std::string>{});

  CHECK_EQ(encode_next_offset(Sorting::Newest, 0, std::nullopt, {5500, 4200, 3800}),
           std::optional<std::string>("3800:1"));
  CHECK_EQ(encode_next_offset(Sorting::Newest, 0, std::nullopt, {5000, 3800, 3800}),
           std::optional<std::string>("3800:2"));
  CHECK_EQ(encode_next_offset(Sorting::Newest, 0, 2048, {3800, 3800, 3800}), std::optional<std::string>("3800:3"));
  CHECK_EQ(encode_next_offset(Sorting::Newest, 2, 9000, {9000, 9000, 9000}), std::optional<std::string>("9000:5"));
  CHECK_EQ(encode_next_offset(Sorting::Oldest, 0, std::nullopt, {8900, 9000, 9100}),
           std::optional<std::string>("9100:1"));
  CHECK_EQ(encode_next_offset(Sorting::None, 0, std::nullopt, {5500, 4200, 3800}),
           std::optional<std::string>("3800:1"));
}
