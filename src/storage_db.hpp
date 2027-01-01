// SPDX-License-Identifier: MPL-2.0
//
// Storage database interface.
//
// The interface mirrors the operations of the Rust `ffsync-db` crate but
// is deliberately synchronous: SQLite access is fast and local, and the HTTP
// server owns one session (and therefore one connection) per request.

#pragma once

#include <cstdint>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "errors.hpp"
#include "sync_timestamp.hpp"

namespace ffsync {

struct Bso {
  std::string id;
  SyncTimestamp modified;
  std::string payload;
  std::optional<std::int32_t> sortindex;
  std::int64_t expiry = 0;
  std::optional<std::string> payload_link;
  std::optional<std::int64_t> payload_size;
};

struct GetBsosParams {
  std::uint64_t user_id = 0;
  std::string collection;
  std::optional<SyncTimestamp> newer;
  std::optional<SyncTimestamp> older;
  Sorting sort = Sorting::None;
  // -1 requests all records (Sync 1.5 "no limit"); positive values are page sizes.
  std::optional<std::int64_t> limit;
  std::optional<Offset> offset;
  std::vector<std::string> ids;
  bool full = false;
};

struct PaginatedBsos {
  std::vector<Bso> items;
  std::optional<std::string> offset;
};

struct PaginatedIds {
  std::vector<std::string> items;
  std::optional<std::string> offset;
};

struct PostBso {
  std::string id;
  std::optional<std::int32_t> sortindex;
  std::optional<std::string> payload;
  std::optional<std::int64_t> payload_size;
  std::optional<std::uint32_t> ttl;
};

struct PutBsoParams {
  std::uint64_t user_id = 0;
  std::string collection;
  std::string id;
  std::optional<std::int32_t> sortindex;
  std::optional<std::string> payload;
  std::optional<std::int64_t> payload_size;
  std::optional<std::uint32_t> ttl;
};

struct QuotaUsage {
  std::uint64_t total_bytes = 0;
  std::int32_t count = 0;
};

struct CreateBatchResult {
  std::string id;
  // Committed size of the collection at the time the batch was created.
  std::optional<std::size_t> size;
};

struct QuotaConfig {
  bool enabled = false;
  bool enforced = false;
  std::uint64_t limit = 0;
  // Per-collection limits applied to batch uploads regardless of enable_quota.
  std::uint64_t max_total_bytes = 0x0FA00000ULL;
  std::uint64_t max_total_records = 10000;
};

class DbSession {
public:
  virtual ~DbSession() = default;

  virtual std::expected<void, DbError> begin(bool for_write) = 0;
  virtual std::expected<void, DbError> commit() = 0;
  virtual std::expected<void, DbError> rollback() = 0;
  [[nodiscard]] virtual SyncTimestamp timestamp() const = 0;

  virtual std::expected<std::map<std::string, SyncTimestamp>, DbError>
  get_collection_timestamps(std::uint64_t user_id) = 0;
  virtual std::expected<SyncTimestamp, DbError> get_collection_timestamp(std::uint64_t user_id,
                                                                         const std::string &collection) = 0;
  virtual std::expected<std::map<std::string, std::int64_t>, DbError> get_collection_counts(std::uint64_t user_id) = 0;
  virtual std::expected<std::map<std::string, std::int64_t>, DbError> get_collection_usage(std::uint64_t user_id) = 0;
  virtual std::expected<SyncTimestamp, DbError> get_storage_timestamp(std::uint64_t user_id) = 0;
  virtual std::expected<std::uint64_t, DbError> get_storage_usage(std::uint64_t user_id) = 0;
  virtual std::expected<QuotaUsage, DbError> get_quota_usage(std::uint64_t user_id) = 0;

  virtual std::expected<void, DbError> delete_storage(std::uint64_t user_id) = 0;
  virtual std::expected<SyncTimestamp, DbError> delete_collection(std::uint64_t user_id,
                                                                  const std::string &collection) = 0;
  virtual std::expected<SyncTimestamp, DbError> delete_bsos(std::uint64_t user_id, const std::string &collection,
                                                            const std::vector<std::string> &ids) = 0;

  virtual std::expected<PaginatedBsos, DbError> get_bsos(const GetBsosParams &params) = 0;
  virtual std::expected<PaginatedIds, DbError> get_bso_ids(const GetBsosParams &params) = 0;
  virtual std::expected<std::optional<Bso>, DbError> get_bso(std::uint64_t user_id, const std::string &collection,
                                                             const std::string &id) = 0;
  virtual std::expected<SyncTimestamp, DbError> get_bso_timestamp(std::uint64_t user_id, const std::string &collection,
                                                                  const std::string &id) = 0;

  virtual std::expected<SyncTimestamp, DbError> put_bso(const PutBsoParams &params) = 0;
  virtual std::expected<SyncTimestamp, DbError> post_bsos(std::uint64_t user_id, const std::string &collection,
                                                          const std::vector<PostBso> &bsos) = 0;
  virtual std::expected<SyncTimestamp, DbError> delete_bso(std::uint64_t user_id, const std::string &collection,
                                                           const std::string &id) = 0;

  virtual std::expected<CreateBatchResult, DbError> create_batch(std::uint64_t user_id, const std::string &collection,
                                                                 const std::vector<PostBso> &bsos) = 0;
  virtual std::expected<bool, DbError> validate_batch(std::uint64_t user_id, const std::string &collection,
                                                      const std::string &batch_id) = 0;
  virtual std::expected<void, DbError> append_to_batch(std::uint64_t user_id, const std::string &collection,
                                                       const CreateBatchResult &batch,
                                                       const std::vector<PostBso> &bsos) = 0;
  virtual std::expected<std::optional<std::string>, DbError>
  get_batch(std::uint64_t user_id, const std::string &collection, const std::string &batch_id) = 0;
  virtual std::expected<SyncTimestamp, DbError> commit_batch(std::uint64_t user_id, const std::string &collection,
                                                             const std::string &batch_id) = 0;
  virtual std::expected<void, DbError> delete_batch(std::uint64_t user_id, const std::string &collection,
                                                    const std::string &batch_id) = 0;

  virtual std::expected<bool, DbError> check() = 0;

  // Resolve the last-modified timestamp of the resource named by the request
  // path, which is what X-Last-Modified reports and what precondition headers
  // are compared against. A missing collection or BSO is treated as zero.
  [[nodiscard]] std::expected<SyncTimestamp, DbError> extract_resource(std::uint64_t user_id,
                                                                       const std::optional<std::string> &collection,
                                                                       const std::optional<std::string> &bso);
};

class StorageDb {
public:
  virtual ~StorageDb() = default;

  virtual std::expected<void, DbError> initialize() = 0;
  [[nodiscard]] virtual std::unique_ptr<DbSession> open_session() = 0;
  [[nodiscard]] virtual bool healthy() = 0;
};

} // namespace ffsync
