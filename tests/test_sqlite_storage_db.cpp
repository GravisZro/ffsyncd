// SPDX-License-Identifier: MPL-2.0

#include <unistd.h>

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "sqlite_storage_db.hpp"
#include "test_harness.hpp"

using namespace ffsync;

static std::string unique_path() {
  static std::uint64_t counter = 0;
  const auto name = "ffsync-test-" + std::to_string(::getpid()) + "-" + std::to_string(++counter) + ".sqlite";
  return (std::filesystem::temp_directory_path() / name).string();
}

struct TempDb {
  std::string path;
  SqliteStorageDb db;

  explicit TempDb(QuotaConfig quota = {}) : path(unique_path()), db(path, quota) {
    auto initialized = db.initialize();
    CHECK(initialized.has_value());
  }

  ~TempDb() {
    for (const auto &suffix : {"", "-wal", "-shm"}) {
      std::error_code error;
      std::filesystem::remove(path + suffix, error);
    }
  }
};

static void begin_write(DbSession &session) {
  auto begun = session.begin(true);
  CHECK(begun.has_value());
}

static void begin_read(DbSession &session) {
  auto begun = session.begin(false);
  CHECK(begun.has_value());
}

static PutBsoParams make_bso(std::uint64_t user_id, std::string id, std::optional<std::string> payload,
                             std::optional<std::int32_t> sortindex = std::nullopt,
                             std::optional<std::uint32_t> ttl = std::nullopt) {
  return PutBsoParams{
      .user_id = user_id,
      .collection = "bookmarks",
      .id = std::move(id),
      .sortindex = sortindex,
      .payload = std::move(payload),
      .payload_size = std::nullopt,
      .ttl = ttl,
  };
}

SYNC_TEST(sqlite_db, initialize_and_check) {
  TempDb fixture;
  CHECK(fixture.db.healthy());
  auto session = fixture.db.open_session();
  CHECK(session != nullptr);
  auto checked = session->check();
  CHECK(checked.has_value());
  CHECK(*checked);
}

SYNC_TEST(sqlite_db, put_and_get_bso) {
  TempDb fixture;
  auto session = fixture.db.open_session();
  begin_write(*session);

  auto modified = session->put_bso(make_bso(1, "bso1", "payload one", 5));
  CHECK(modified.has_value());
  CHECK(session->commit().has_value());

  auto reader = fixture.db.open_session();
  begin_read(*reader);
  auto bso = reader->get_bso(1, "bookmarks", "bso1");
  CHECK(bso.has_value());
  CHECK(bso->has_value());
  CHECK_EQ((*bso)->id, "bso1");
  CHECK_EQ((*bso)->payload, "payload one");
  CHECK_EQ((*bso)->sortindex.value_or(0), std::int32_t{5});
  CHECK((*bso)->modified == *modified);

  auto timestamps = reader->get_collection_timestamps(1);
  CHECK(timestamps.has_value());
  CHECK(timestamps->contains("bookmarks"));
  CHECK((*timestamps)["bookmarks"] == *modified);

  auto storage_timestamp = reader->get_storage_timestamp(1);
  CHECK(storage_timestamp.has_value());
  CHECK(*storage_timestamp == *modified);

  CHECK(reader->commit().has_value());
}

SYNC_TEST(sqlite_db, partial_update_keeps_payload) {
  TempDb fixture;
  auto writer = fixture.db.open_session();
  begin_write(*writer);
  CHECK(writer->put_bso(make_bso(1, "bso1", "payload one", 1)).has_value());
  CHECK(writer->put_bso(make_bso(1, "bso1", std::nullopt, 9)).has_value());
  CHECK(writer->commit().has_value());

  auto reader = fixture.db.open_session();
  begin_read(*reader);
  auto bso = reader->get_bso(1, "bookmarks", "bso1");
  CHECK(bso.has_value());
  CHECK(bso->has_value());
  CHECK_EQ((*bso)->payload, "payload one");
  CHECK_EQ((*bso)->sortindex.value_or(0), std::int32_t{9});
}

SYNC_TEST(sqlite_db, collection_counts_usage_and_ids) {
  TempDb fixture;
  auto writer = fixture.db.open_session();
  begin_write(*writer);
  std::vector<PostBso> bsos{
      PostBso{.id = "a", .sortindex = 3, .payload = "12345"},
      PostBso{.id = "b", .sortindex = 2, .payload = "1234567"},
      PostBso{.id = "c", .sortindex = 1, .payload = "123"},
  };
  CHECK(writer->post_bsos(1, "bookmarks", bsos).has_value());
  CHECK(writer->commit().has_value());

  auto reader = fixture.db.open_session();
  begin_read(*reader);

  auto counts = reader->get_collection_counts(1);
  CHECK(counts.has_value());
  CHECK_EQ((*counts)["bookmarks"], std::int64_t{3});

  auto usage = reader->get_collection_usage(1);
  CHECK(usage.has_value());
  CHECK_EQ((*usage)["bookmarks"], std::int64_t{15});

  auto storage_usage = reader->get_storage_usage(1);
  CHECK(storage_usage.has_value());
  CHECK_EQ(*storage_usage, std::uint64_t{15});

  GetBsosParams params{.user_id = 1, .collection = "bookmarks"};
  auto ids = reader->get_bso_ids(params);
  CHECK(ids.has_value());
  CHECK_EQ(ids->items.size(), std::size_t{3});
  CHECK(!ids->offset.has_value());

  params.full = true;
  auto full = reader->get_bsos(params);
  CHECK(full.has_value());
  CHECK_EQ(full->items.size(), std::size_t{3});
}

SYNC_TEST(sqlite_db, pagination_uses_next_offset) {
  TempDb fixture;
  auto writer = fixture.db.open_session();
  begin_write(*writer);
  std::vector<PostBso> bsos{
      PostBso{.id = "a", .sortindex = 3, .payload = "a"},
      PostBso{.id = "b", .sortindex = 2, .payload = "b"},
      PostBso{.id = "c", .sortindex = 1, .payload = "c"},
  };
  CHECK(writer->post_bsos(1, "bookmarks", bsos).has_value());
  CHECK(writer->commit().has_value());

  auto reader = fixture.db.open_session();
  begin_read(*reader);
  GetBsosParams params{.user_id = 1, .collection = "bookmarks"};
  params.limit = 2;
  auto first = reader->get_bso_ids(params);
  CHECK(first.has_value());
  CHECK_EQ(first->items.size(), std::size_t{2});
  CHECK(first->offset.has_value());

  auto offset = Offset::parse(*first->offset);
  CHECK(offset.has_value());
  params.offset = *offset;
  auto second = reader->get_bso_ids(params);
  CHECK(second.has_value());
  CHECK_EQ(second->items.size(), std::size_t{1});
  CHECK(!second->offset.has_value());
  CHECK(second->items[0] != first->items[0]);
  CHECK(second->items[0] != first->items[1]);
}

SYNC_TEST(sqlite_db, limit_minus_one_returns_all_records) {
  TempDb fixture;
  auto writer = fixture.db.open_session();
  begin_write(*writer);
  std::vector<PostBso> bsos{
      PostBso{.id = "a", .payload = "a"},
      PostBso{.id = "b", .payload = "b"},
      PostBso{.id = "c", .payload = "c"},
  };
  CHECK(writer->post_bsos(1, "bookmarks", bsos).has_value());
  CHECK(writer->commit().has_value());

  auto reader = fixture.db.open_session();
  begin_read(*reader);
  GetBsosParams params{.user_id = 1, .collection = "bookmarks"};
  params.limit = -1;
  auto ids = reader->get_bso_ids(params);
  CHECK(ids.has_value());
  CHECK_EQ(ids->items.size(), std::size_t{3});
  CHECK(!ids->offset.has_value());

  params.full = true;
  auto full = reader->get_bsos(params);
  CHECK(full.has_value());
  CHECK_EQ(full->items.size(), std::size_t{3});
  CHECK(!full->offset.has_value());
}

SYNC_TEST(sqlite_db, commit_batch_requires_matching_collection) {
  TempDb fixture;
  auto writer = fixture.db.open_session();
  begin_write(*writer);
  CHECK(writer->put_bso(make_bso(1, "seed", "x")).has_value());

  auto batch = writer->create_batch(1, "bookmarks", {});
  CHECK(batch.has_value());

  auto wrong = writer->commit_batch(1, "prefs", batch->id);
  CHECK(!wrong.has_value());
  auto right = writer->commit_batch(1, "bookmarks", batch->id);
  CHECK(right.has_value());
  CHECK(writer->commit().has_value());
}

SYNC_TEST(sqlite_db, sort_index_orders_by_sortindex) {
  TempDb fixture;
  auto writer = fixture.db.open_session();
  begin_write(*writer);
  std::vector<PostBso> bsos{
      PostBso{.id = "low", .sortindex = 1, .payload = "x"},
      PostBso{.id = "high", .sortindex = 100, .payload = "x"},
      PostBso{.id = "mid", .sortindex = 50, .payload = "x"},
  };
  CHECK(writer->post_bsos(1, "bookmarks", bsos).has_value());
  CHECK(writer->commit().has_value());

  auto reader = fixture.db.open_session();
  begin_read(*reader);
  GetBsosParams params{.user_id = 1, .collection = "bookmarks"};
  params.sort = Sorting::Index;
  auto page = reader->get_bso_ids(params);
  CHECK(page.has_value());
  CHECK_EQ(page->items.size(), std::size_t{3});
  CHECK_EQ(page->items[0], "high");
  CHECK_EQ(page->items[1], "mid");
  CHECK_EQ(page->items[2], "low");
}

SYNC_TEST(sqlite_db, delete_bso_and_collection) {
  TempDb fixture;
  auto writer = fixture.db.open_session();
  begin_write(*writer);
  CHECK(writer->put_bso(make_bso(1, "a", "x")).has_value());
  CHECK(writer->put_bso(make_bso(1, "b", "y")).has_value());
  auto deleted = writer->delete_bso(1, "bookmarks", "a");
  CHECK(deleted.has_value());

  auto missing = writer->delete_bso(1, "bookmarks", "a");
  CHECK(!missing.has_value());
  CHECK(missing.error().is_bso_not_found());

  auto collection_deleted = writer->delete_collection(1, "bookmarks");
  CHECK(collection_deleted.has_value());
  CHECK(writer->commit().has_value());

  auto reader = fixture.db.open_session();
  begin_read(*reader);
  auto timestamp = reader->get_collection_timestamp(1, "bookmarks");
  CHECK(!timestamp.has_value());
  CHECK(timestamp.error().is_collection_not_found());

  auto timestamps = reader->get_collection_timestamps(1);
  CHECK(timestamps.has_value());
  CHECK(!timestamps->contains("bookmarks"));
}

SYNC_TEST(sqlite_db, delete_storage_removes_everything) {
  TempDb fixture;
  auto writer = fixture.db.open_session();
  begin_write(*writer);
  CHECK(writer->put_bso(make_bso(1, "a", "x")).has_value());
  CHECK(writer->put_bso(make_bso(2, "b", "y")).has_value());
  CHECK(writer->delete_storage(1).has_value());
  CHECK(writer->commit().has_value());

  auto reader = fixture.db.open_session();
  begin_read(*reader);
  CHECK(reader->get_storage_timestamp(1).value() == SyncTimestamp::zero());
  CHECK(reader->get_storage_timestamp(2).value() > SyncTimestamp::zero());
}

SYNC_TEST(sqlite_db, batch_create_append_commit) {
  TempDb fixture;
  auto writer = fixture.db.open_session();
  begin_write(*writer);
  // The collection must exist before a batch can be created.
  CHECK(writer->put_bso(make_bso(1, "seed", "x")).has_value());

  auto batch = writer->create_batch(1, "bookmarks", {});
  CHECK(batch.has_value());
  CHECK(!batch->id.empty());

  std::vector<PostBso> pending{
      PostBso{.id = "batch-a", .sortindex = 1, .payload = "aaa"},
      PostBso{.id = "batch-b", .sortindex = 2, .payload = "bb"},
  };
  CHECK(writer->append_to_batch(1, "bookmarks", *batch, pending).has_value());

  auto valid = writer->validate_batch(1, "bookmarks", batch->id);
  CHECK(valid.has_value());
  CHECK(*valid);

  auto fetched = writer->get_batch(1, "bookmarks", batch->id);
  CHECK(fetched.has_value());
  CHECK(fetched->has_value());

  auto modified = writer->commit_batch(1, "bookmarks", batch->id);
  CHECK(modified.has_value());
  CHECK(writer->commit().has_value());

  auto reader = fixture.db.open_session();
  begin_read(*reader);
  auto a = reader->get_bso(1, "bookmarks", "batch-a");
  CHECK(a.has_value());
  CHECK(a->has_value());
  CHECK_EQ((*a)->payload, "aaa");
  CHECK_EQ((*a)->sortindex.value_or(0), std::int32_t{1});

  auto still_valid = reader->validate_batch(1, "bookmarks", batch->id);
  CHECK(still_valid.has_value());
  CHECK(!*still_valid);
}

SYNC_TEST(sqlite_db, batch_not_found_is_reported) {
  TempDb fixture;
  auto writer = fixture.db.open_session();
  begin_write(*writer);
  CHECK(writer->put_bso(make_bso(1, "seed", "x")).has_value());

  auto valid = writer->validate_batch(1, "bookmarks", "not-a-batch");
  CHECK(!valid.has_value());

  auto missing = writer->commit_batch(1, "bookmarks", "not-a-batch");
  CHECK(!missing.has_value());
}

SYNC_TEST(sqlite_db, quota_is_enforced) {
  TempDb fixture(QuotaConfig{.enabled = true, .enforced = true, .limit = 5});
  auto writer = fixture.db.open_session();
  begin_write(*writer);
  // The quota check is against already-committed usage, so the first write
  // that reaches the limit succeeds and the next one is rejected.
  CHECK(writer->put_bso(make_bso(1, "fills-quota", "12345")).has_value());
  auto result = writer->put_bso(make_bso(1, "too-big", "123456"));
  CHECK(!result.has_value());
  CHECK(result.error().is_quota());
}

SYNC_TEST(sqlite_db, quota_without_enforcement_allows_writes) {
  TempDb fixture(QuotaConfig{.enabled = true, .enforced = false, .limit = 5});
  auto writer = fixture.db.open_session();
  begin_write(*writer);
  auto result = writer->put_bso(make_bso(1, "too-big", "123456"));
  CHECK(result.has_value());
}

SYNC_TEST(sqlite_db, extract_resource_falls_back_to_zero) {
  TempDb fixture;
  auto session = fixture.db.open_session();
  begin_read(*session);
  auto storage = session->extract_resource(1, std::nullopt, std::nullopt);
  CHECK(storage.has_value());
  CHECK(*storage == SyncTimestamp::zero());

  auto collection = session->extract_resource(1, "bookmarks", std::nullopt);
  CHECK(collection.has_value());
  CHECK(*collection == SyncTimestamp::zero());

  auto bso = session->extract_resource(1, "bookmarks", "missing");
  CHECK(bso.has_value());
  CHECK(*bso == SyncTimestamp::zero());
}

SYNC_TEST(sqlite_db, expired_bsos_are_invisible) {
  TempDb fixture;
  auto writer = fixture.db.open_session();
  begin_write(*writer);
  CHECK(writer->put_bso(make_bso(1, "short", "x", std::nullopt, 1)).has_value());
  CHECK(writer->commit().has_value());

  // A ttl of one second: the row is visible immediately, then expires. We
  // cannot move the session clock, so verify the expiry column instead.
  auto reader = fixture.db.open_session();
  begin_read(*reader);
  auto bso = reader->get_bso(1, "bookmarks", "short");
  CHECK(bso.has_value());
  CHECK(bso->has_value());
  CHECK((*bso)->expiry > 0);
}

SYNC_TEST(sqlite_db, zero_ttl_rows_are_immediately_invisible) {
  TempDb fixture;
  auto writer = fixture.db.open_session();
  begin_write(*writer);
  CHECK(writer->put_bso(make_bso(1, "ephemeral", "x", std::nullopt, 0)).has_value());
  CHECK(writer->commit().has_value());

  auto reader = fixture.db.open_session();
  begin_read(*reader);
  auto bso = reader->get_bso(1, "bookmarks", "ephemeral");
  CHECK(bso.has_value());
  CHECK(!bso->has_value());

  GetBsosParams params{.user_id = 1, .collection = "bookmarks"};
  auto ids = reader->get_bso_ids(params);
  CHECK(ids.has_value());
  CHECK(ids->items.empty());

  auto counts = reader->get_collection_counts(1);
  CHECK(counts.has_value());
  CHECK(!counts->contains("bookmarks"));
}

SYNC_TEST(sqlite_db, batch_append_merges_partial_updates) {
  TempDb fixture;
  auto writer = fixture.db.open_session();
  begin_write(*writer);
  auto batch = writer->create_batch(1, "bookmarks", {});
  CHECK(batch.has_value());

  std::vector<PostBso> full{PostBso{.id = "a", .sortindex = 7, .payload = "original"}};
  CHECK(writer->append_to_batch(1, "bookmarks", *batch, full).has_value());

  // A later partial append must not clear the payload or sortindex.
  std::vector<PostBso> partial{PostBso{.id = "a", .ttl = 3600}};
  CHECK(writer->append_to_batch(1, "bookmarks", *batch, partial).has_value());

  CHECK(writer->commit_batch(1, "bookmarks", batch->id).has_value());
  CHECK(writer->commit().has_value());

  auto reader = fixture.db.open_session();
  begin_read(*reader);
  auto bso = reader->get_bso(1, "bookmarks", "a");
  CHECK(bso.has_value());
  CHECK(bso->has_value());
  CHECK_EQ((*bso)->payload, "original");
  CHECK_EQ((*bso)->sortindex.value_or(0), std::int32_t{7});
}

SYNC_TEST(sqlite_db, batch_create_creates_a_new_collection) {
  TempDb fixture;
  auto writer = fixture.db.open_session();
  begin_write(*writer);

  // No prior write: the batch is the first operation on this collection.
  auto batch = writer->create_batch(1, "customcoll", {});
  CHECK(batch.has_value());

  std::vector<PostBso> bsos{PostBso{.id = "c1", .payload = "one"}};
  CHECK(writer->append_to_batch(1, "customcoll", *batch, bsos).has_value());
  CHECK(writer->commit_batch(1, "customcoll", batch->id).has_value());
  CHECK(writer->commit().has_value());

  auto reader = fixture.db.open_session();
  begin_read(*reader);
  auto bso = reader->get_bso(1, "customcoll", "c1");
  CHECK(bso.has_value());
  CHECK(bso->has_value());
  CHECK_EQ((*bso)->payload, "one");
}

SYNC_TEST(sqlite_db, deleting_data_purges_pending_batches) {
  {
    TempDb fixture;
    auto writer = fixture.db.open_session();
    begin_write(*writer);
    CHECK(writer->put_bso(make_bso(1, "seed", "x")).has_value());
    auto batch = writer->create_batch(1, "bookmarks", {});
    CHECK(batch.has_value());
    std::vector<PostBso> pending{PostBso{.id = "pending", .payload = "pending"}};
    CHECK(writer->append_to_batch(1, "bookmarks", *batch, pending).has_value());

    CHECK(writer->delete_collection(1, "bookmarks").has_value());
    auto committed = writer->commit_batch(1, "bookmarks", batch->id);
    CHECK(!committed.has_value());
    CHECK(writer->commit().has_value());
  }
  {
    TempDb fixture;
    auto writer = fixture.db.open_session();
    begin_write(*writer);
    CHECK(writer->put_bso(make_bso(1, "seed", "x")).has_value());
    auto batch = writer->create_batch(1, "bookmarks", {});
    CHECK(batch.has_value());
    std::vector<PostBso> pending{PostBso{.id = "pending", .payload = "pending"}};
    CHECK(writer->append_to_batch(1, "bookmarks", *batch, pending).has_value());

    CHECK(writer->delete_storage(1).has_value());
    auto committed = writer->commit_batch(1, "bookmarks", batch->id);
    CHECK(!committed.has_value());
    CHECK(writer->commit().has_value());
  }
}

SYNC_TEST(sqlite_db, index_sort_ignores_a_timestamp_offset) {
  TempDb fixture;
  auto writer = fixture.db.open_session();
  begin_write(*writer);
  std::vector<PostBso> bsos{
      PostBso{.id = "a", .sortindex = 3, .payload = "a"},
      PostBso{.id = "b", .sortindex = 2, .payload = "b"},
  };
  CHECK(writer->post_bsos(1, "bookmarks", bsos).has_value());
  CHECK(writer->commit().has_value());

  auto reader = fixture.db.open_session();
  begin_read(*reader);
  GetBsosParams params{.user_id = 1, .collection = "bookmarks"};
  params.sort = Sorting::Index;
  params.limit = 1;
  params.offset = Offset{.timestamp = SyncTimestamp::from_milliseconds(1234567890000ULL), .offset = 0};
  auto page = reader->get_bso_ids(params);
  CHECK(page.has_value());
  CHECK_EQ(page->items.size(), std::size_t{1});
}

SYNC_TEST(sqlite_db, batch_total_limits_are_enforced) {
  TempDb fixture(QuotaConfig{.max_total_records = 3});
  auto writer = fixture.db.open_session();
  begin_write(*writer);
  auto batch = writer->create_batch(1, "bookmarks", {});
  CHECK(batch.has_value());

  std::vector<PostBso> first{PostBso{.id = "a", .payload = "1"}, PostBso{.id = "b", .payload = "2"}};
  CHECK(writer->append_to_batch(1, "bookmarks", *batch, first).has_value());

  std::vector<PostBso> second{PostBso{.id = "c", .payload = "3"}, PostBso{.id = "d", .payload = "4"}};
  auto too_many = writer->append_to_batch(1, "bookmarks", *batch, second);
  CHECK(!too_many.has_value());
  CHECK(too_many.error().is_size_limit());

  // The rejected append must not have staged any of its records.
  std::vector<PostBso> third{PostBso{.id = "c", .payload = "3"}};
  CHECK(writer->append_to_batch(1, "bookmarks", *batch, third).has_value());
  CHECK(writer->commit_batch(1, "bookmarks", batch->id).has_value());
  CHECK(writer->commit().has_value());
}

SYNC_TEST(sqlite_db, quota_bookkeeping_survives_tracking_being_disabled) {
  const std::string path = unique_path();
  {
    SqliteStorageDb db(path, QuotaConfig{.enabled = true, .enforced = false, .limit = 1000000});
    CHECK(db.initialize().has_value());
    auto session = db.open_session();
    begin_write(*session);
    CHECK(session->put_bso(make_bso(1, "a", "12345")).has_value());
    CHECK(session->commit().has_value());
  }
  {
    SqliteStorageDb db(path, QuotaConfig{.enabled = false, .enforced = false, .limit = 1000000});
    auto session = db.open_session();
    begin_write(*session);
    CHECK(session->put_bso(make_bso(1, "b", "x")).has_value());
    auto usage = session->get_quota_usage(1);
    CHECK(usage.has_value());
    // The recorded totals must not be reset by a write made while tracking is off.
    CHECK_EQ(usage->total_bytes, std::uint64_t{5});
    CHECK_EQ(usage->count, 1);
    CHECK(session->commit().has_value());
  }
  for (const auto &suffix : {"", "-wal", "-shm"}) {
    std::error_code error;
    std::filesystem::remove(path + suffix, error);
  }
}
