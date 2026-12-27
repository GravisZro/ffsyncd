// SPDX-License-Identifier: MPL-2.0
//
// SQLite implementation of the storage database.
//
// The schema mirrors the MySQL backend's tables (bso, collections,
// user_collections, batch_uploads, batch_upload_items) with SQLite types. One
// connection is opened per request session; WAL mode and a busy timeout allow
// concurrent readers and a single writer.

#pragma once

#include <memory>
#include <string>

#include "ffsync/storage_db.hpp"

namespace ffsync {

class SqliteStorageDb final : public StorageDb {
  public:
    explicit SqliteStorageDb(std::string path, QuotaConfig quota = {});
    ~SqliteStorageDb() override;

    SqliteStorageDb(const SqliteStorageDb&) = delete;
    SqliteStorageDb& operator=(const SqliteStorageDb&) = delete;

    std::expected<void, DbError> initialize() override;
    [[nodiscard]] std::unique_ptr<DbSession> open_session() override;
    [[nodiscard]] bool healthy() override;

  private:
    std::string path_;
    QuotaConfig quota_;
};

}  // namespace ffsync
