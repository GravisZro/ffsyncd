// SPDX-License-Identifier: MPL-2.0

#include "ffsync/sqlite_storage_db.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "ffsync/codec.hpp"

namespace ffsync {
namespace {

constexpr std::int64_t kDefaultBsoTtl = 2'100'000'000;
constexpr std::int64_t kMaxTtl = 2'100'000'000;
constexpr std::int64_t kBatchLifetime = 2 * 60 * 60 * 1000;
constexpr std::int64_t kDefaultLimit = 10'000;
constexpr std::int64_t kTombstoneCollection = 0;
constexpr std::int64_t kFirstCustomCollectionId = 101;

class SqliteError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

class SqliteConstraint : public SqliteError {
  public:
    using SqliteError::SqliteError;
};

class DbFailure : public std::exception {
  public:
    explicit DbFailure(DbError error) : error_(std::move(error)) {}
    [[nodiscard]] const DbError& error() const { return error_; }
    [[nodiscard]] const char* what() const noexcept override { return "database error"; }

  private:
    DbError error_;
};

[[noreturn]] void fail_sqlite(sqlite3* db) {
    throw SqliteError(sqlite3_errmsg(db));
}

struct Connection {
    sqlite3* db = nullptr;

    Connection() = default;
    explicit Connection(sqlite3* handle) : db(handle) {}
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    Connection(Connection&& other) noexcept : db(std::exchange(other.db, nullptr)) {}
    Connection& operator=(Connection&& other) noexcept {
        if (this != &other) {
            if (db != nullptr) {
                sqlite3_close(db);
            }
            db = std::exchange(other.db, nullptr);
        }
        return *this;
    }
    ~Connection() {
        if (db != nullptr) {
            sqlite3_close(db);
        }
    }
};

Connection open_connection(const std::string& path, bool create) {
    sqlite3* handle = nullptr;
    const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX |
                      (create ? SQLITE_OPEN_CREATE : 0);
    const int result = sqlite3_open_v2(path.c_str(), &handle, flags, nullptr);
    if (result != SQLITE_OK) {
        std::string message = handle != nullptr ? sqlite3_errmsg(handle)
                                                : "unable to open database";
        if (handle != nullptr) {
            sqlite3_close(handle);
        }
        throw SqliteError(message);
    }
    sqlite3_busy_timeout(handle, 5000);
    if (sqlite3_exec(handle, "PRAGMA foreign_keys = ON", nullptr, nullptr, nullptr) !=
        SQLITE_OK) {
        const std::string message = sqlite3_errmsg(handle);
        sqlite3_close(handle);
        throw SqliteError(message);
    }
    return Connection(handle);
}

void exec(sqlite3* db, std::string_view sql) {
    char* error = nullptr;
    const int result =
        sqlite3_exec(db, std::string(sql).c_str(), nullptr, nullptr, &error);
    if (result != SQLITE_OK) {
        std::string message = error != nullptr ? error : sqlite3_errmsg(db);
        sqlite3_free(error);
        throw SqliteError(message);
    }
}

class Statement {
  public:
    Statement(sqlite3* db, std::string_view sql) : db_(db) {
        const int result = sqlite3_prepare_v2(db, sql.data(),
                                              static_cast<int>(sql.size()), &statement_,
                                              nullptr);
        if (result != SQLITE_OK) {
            fail_sqlite(db);
        }
    }

    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;

    ~Statement() {
        if (statement_ != nullptr) {
            sqlite3_finalize(statement_);
        }
    }

    Statement& bind_int(int index, std::int64_t value) {
        if (sqlite3_bind_int64(statement_, index, value) != SQLITE_OK) {
            fail_sqlite(db_);
        }
        return *this;
    }

    Statement& bind_opt_int(int index, std::optional<std::int64_t> value) {
        if (value.has_value()) {
            return bind_int(index, *value);
        }
        if (sqlite3_bind_null(statement_, index) != SQLITE_OK) {
            fail_sqlite(db_);
        }
        return *this;
    }

    Statement& bind_text(int index, std::string_view value) {
        if (sqlite3_bind_text(statement_, index, value.data(),
                              static_cast<int>(value.size()), SQLITE_TRANSIENT) !=
            SQLITE_OK) {
            fail_sqlite(db_);
        }
        return *this;
    }

    Statement& bind_opt_text(int index, const std::optional<std::string>& value) {
        if (value.has_value()) {
            return bind_text(index, *value);
        }
        if (sqlite3_bind_null(statement_, index) != SQLITE_OK) {
            fail_sqlite(db_);
        }
        return *this;
    }

    // Returns SQLITE_ROW or SQLITE_DONE.
    int step() {
        const int result = sqlite3_step(statement_);
        if (result == SQLITE_CONSTRAINT) {
            throw SqliteConstraint(sqlite3_errmsg(db_));
        }
        if (result != SQLITE_ROW && result != SQLITE_DONE) {
            fail_sqlite(db_);
        }
        return result;
    }

    bool next() { return step() == SQLITE_ROW; }

    void execute() {
        while (step() == SQLITE_ROW) {
        }
    }

    [[nodiscard]] bool is_null(int column) const {
        return sqlite3_column_type(statement_, column) == SQLITE_NULL;
    }

    [[nodiscard]] std::int64_t column_int64(int column) const {
        return sqlite3_column_int64(statement_, column);
    }

    [[nodiscard]] std::optional<std::int64_t> column_opt_int64(int column) const {
        if (is_null(column)) {
            return std::nullopt;
        }
        return sqlite3_column_int64(statement_, column);
    }

    [[nodiscard]] std::string column_text(int column) const {
        const auto* text = sqlite3_column_text(statement_, column);
        if (text == nullptr) {
            return {};
        }
        const int size = sqlite3_column_bytes(statement_, column);
        return std::string(reinterpret_cast<const char*>(text),
                           static_cast<std::size_t>(size));
    }

    [[nodiscard]] std::optional<std::string> column_opt_text(int column) const {
        if (is_null(column)) {
            return std::nullopt;
        }
        return column_text(column);
    }

    [[nodiscard]] sqlite3_stmt* raw() { return statement_; }

  private:
    sqlite3* db_ = nullptr;
    sqlite3_stmt* statement_ = nullptr;
};

template <typename Function>
auto guard(Function&& function) -> std::invoke_result_t<Function> {
    using Result = std::invoke_result_t<Function>;
    try {
        return std::invoke(std::forward<Function>(function));
    } catch (const DbFailure& failure) {
        return Result(std::unexpected(failure.error()));
    } catch (const std::exception& error) {
        return Result(std::unexpected(DbError::internal(error.what())));
    }
}

std::string encode_batch_id(std::int64_t id) {
    const std::string text = std::to_string(id);
    const std::span<const std::byte> bytes(
        reinterpret_cast<const std::byte*>(text.data()), text.size());
    return codec::base64_encode(bytes);
}

std::int64_t decode_batch_id(std::string_view id) {
    std::vector<std::byte> bytes;
    if (auto decoded = codec::base64_decode(id); decoded.has_value()) {
        bytes = std::move(*decoded);
    } else {
        bytes.assign(reinterpret_cast<const std::byte*>(id.data()),
                     reinterpret_cast<const std::byte*>(id.data()) + id.size());
    }

    std::int64_t value = 0;
    const auto* begin = reinterpret_cast<const char*>(bytes.data());
    const auto* end = begin + bytes.size();
    const auto result = std::from_chars(begin, end, value);
    if (result.ec != std::errc{} || result.ptr != end) {
        throw DbFailure(DbError::internal("Invalid batch_id"));
    }
    return value;
}

std::string in_placeholders(std::size_t count) {
    std::string placeholders;
    for (std::size_t i = 0; i < count; ++i) {
        if (i != 0) {
            placeholders += ',';
        }
        placeholders += '?';
    }
    return placeholders;
}

class SqliteSession final : public DbSession {
  public:
    SqliteSession(std::string path, QuotaConfig quota)
        : connection_(open_connection(path, true)),
          quota_(quota),
          timestamp_(SyncTimestamp::now()) {}

    std::expected<void, DbError> begin(bool for_write) override {
        return guard([&]() -> std::expected<void, DbError> {
            exec(db(), for_write ? "BEGIN IMMEDIATE" : "BEGIN DEFERRED");
            in_transaction_ = true;
            write_transaction_ = for_write;
            return {};
        });
    }

    std::expected<void, DbError> commit() override {
        return guard([&]() -> std::expected<void, DbError> {
            if (!in_transaction_) {
                return {};
            }
            exec(db(), "COMMIT");
            in_transaction_ = false;
            return {};
        });
    }

    std::expected<void, DbError> rollback() override {
        return guard([&]() -> std::expected<void, DbError> {
            if (!in_transaction_) {
                return {};
            }
            exec(db(), "ROLLBACK");
            in_transaction_ = false;
            return {};
        });
    }

    [[nodiscard]] SyncTimestamp timestamp() const override { return timestamp_; }

    std::expected<std::map<std::string, SyncTimestamp>, DbError>
    get_collection_timestamps(std::uint64_t user_id) override {
        return guard([&]() -> std::expected<std::map<std::string, SyncTimestamp>, DbError> {
            Statement statement(
                db(),
                "SELECT c.name, uc.last_modified FROM user_collections uc "
                "JOIN collections c ON c.id = uc.collection "
                "WHERE uc.userid = ? AND uc.collection != ?");
            statement.bind_int(1, static_cast<std::int64_t>(user_id));
            statement.bind_int(2, kTombstoneCollection);
            std::map<std::string, SyncTimestamp> result;
            while (statement.next()) {
                auto modified =
                    SyncTimestamp::from_i64(statement.column_int64(1));
                if (!modified.has_value()) {
                    throw DbFailure(DbError::internal(modified.error()));
                }
                result.emplace(statement.column_text(0), *modified);
            }
            return result;
        });
    }

    std::expected<SyncTimestamp, DbError> get_collection_timestamp(
        std::uint64_t user_id, const std::string& collection) override {
        return guard([&]() -> std::expected<SyncTimestamp, DbError> {
            const std::int64_t collection_id = require_collection_id(collection);
            Statement statement(db(),
                                "SELECT last_modified FROM user_collections "
                                "WHERE userid = ? AND collection = ?");
            statement.bind_int(1, static_cast<std::int64_t>(user_id));
            statement.bind_int(2, collection_id);
            if (!statement.next()) {
                throw DbFailure(DbError::collection_not_found());
            }
            auto modified = SyncTimestamp::from_i64(statement.column_int64(0));
            if (!modified.has_value()) {
                throw DbFailure(DbError::internal(modified.error()));
            }
            return *modified;
        });
    }

    std::expected<std::map<std::string, std::int64_t>, DbError> get_collection_counts(
        std::uint64_t user_id) override {
        return guard([&]() -> std::expected<std::map<std::string, std::int64_t>, DbError> {
            Statement statement(
                db(),
                "SELECT c.name, COUNT(b.id) FROM bso b "
                "JOIN collections c ON c.id = b.collection "
                "WHERE b.userid = ? AND b.ttl > ? GROUP BY b.collection");
            statement.bind_int(1, static_cast<std::int64_t>(user_id));
            statement.bind_int(2, timestamp_.as_i64());
            std::map<std::string, std::int64_t> result;
            while (statement.next()) {
                result.emplace(statement.column_text(0), statement.column_int64(1));
            }
            return result;
        });
    }

    std::expected<std::map<std::string, std::int64_t>, DbError> get_collection_usage(
        std::uint64_t user_id) override {
        return guard([&]() -> std::expected<std::map<std::string, std::int64_t>, DbError> {
            Statement statement(
                db(),
                "SELECT c.name, COALESCE(SUM(LENGTH(b.payload)), 0) FROM bso b "
                "JOIN collections c ON c.id = b.collection "
                "WHERE b.userid = ? AND b.ttl > ? GROUP BY b.collection");
            statement.bind_int(1, static_cast<std::int64_t>(user_id));
            statement.bind_int(2, timestamp_.as_i64());
            std::map<std::string, std::int64_t> result;
            while (statement.next()) {
                result.emplace(statement.column_text(0), statement.column_int64(1));
            }
            return result;
        });
    }

    std::expected<SyncTimestamp, DbError> get_storage_timestamp(
        std::uint64_t user_id) override {
        return guard([&]() -> std::expected<SyncTimestamp, DbError> {
            Statement statement(db(),
                                "SELECT COALESCE(MAX(last_modified), 0) "
                                "FROM user_collections WHERE userid = ?");
            statement.bind_int(1, static_cast<std::int64_t>(user_id));
            if (!statement.next()) {
                return SyncTimestamp::zero();
            }
            auto modified = SyncTimestamp::from_i64(statement.column_int64(0));
            if (!modified.has_value()) {
                throw DbFailure(DbError::internal(modified.error()));
            }
            return *modified;
        });
    }

    std::expected<std::uint64_t, DbError> get_storage_usage(
        std::uint64_t user_id) override {
        return guard([&]() -> std::expected<std::uint64_t, DbError> {
            Statement statement(db(),
                                "SELECT COALESCE(SUM(LENGTH(payload)), 0) FROM bso "
                                "WHERE userid = ? AND ttl > ?");
            statement.bind_int(1, static_cast<std::int64_t>(user_id));
            statement.bind_int(2, timestamp_.as_i64());
            if (!statement.next()) {
                return 0;
            }
            return static_cast<std::uint64_t>(statement.column_int64(0));
        });
    }

    std::expected<QuotaUsage, DbError> get_quota_usage(
        std::uint64_t user_id) override {
        return guard([&]() -> std::expected<QuotaUsage, DbError> {
            Statement statement(
                db(),
                "SELECT COALESCE(SUM(COALESCE(total_bytes, 0)), 0), "
                "COALESCE(SUM(COALESCE(\"count\", 0)), 0) "
                "FROM user_collections WHERE userid = ?");
            statement.bind_int(1, static_cast<std::int64_t>(user_id));
            if (!statement.next()) {
                return QuotaUsage{};
            }
            return QuotaUsage{
                .total_bytes = static_cast<std::uint64_t>(statement.column_int64(0)),
                .count = static_cast<std::int32_t>(statement.column_int64(1)),
            };
        });
    }

    std::expected<void, DbError> delete_storage(std::uint64_t user_id) override {
        return guard([&]() -> std::expected<void, DbError> {
            Statement bsos(db(), "DELETE FROM bso WHERE userid = ?");
            bsos.bind_int(1, static_cast<std::int64_t>(user_id));
            bsos.execute();

            Statement collections(db(),
                                  "DELETE FROM user_collections WHERE userid = ?");
            collections.bind_int(1, static_cast<std::int64_t>(user_id));
            collections.execute();
            return {};
        });
    }

    std::expected<SyncTimestamp, DbError> delete_collection(
        std::uint64_t user_id, const std::string& collection) override {
        return guard([&]() -> std::expected<SyncTimestamp, DbError> {
            const std::int64_t collection_id = require_collection_id(collection);
            std::int64_t affected = 0;

            Statement bsos(db(),
                           "DELETE FROM bso WHERE userid = ? AND collection = ?");
            bsos.bind_int(1, static_cast<std::int64_t>(user_id));
            bsos.bind_int(2, collection_id);
            bsos.execute();
            affected += sqlite3_changes(db());

            Statement metadata(
                db(),
                "DELETE FROM user_collections WHERE userid = ? AND collection = ?");
            metadata.bind_int(1, static_cast<std::int64_t>(user_id));
            metadata.bind_int(2, collection_id);
            metadata.execute();
            affected += sqlite3_changes(db());

            if (affected == 0) {
                throw DbFailure(DbError::collection_not_found());
            }
            erect_tombstone(user_id);
            return get_storage_timestamp_inner(user_id);
        });
    }

    std::expected<SyncTimestamp, DbError> delete_bsos(
        std::uint64_t user_id, const std::string& collection,
        const std::vector<std::string>& ids) override {
        return guard([&]() -> std::expected<SyncTimestamp, DbError> {
            const std::int64_t collection_id = require_collection_id(collection);
            if (!ids.empty()) {
                Statement statement(
                    db(), "DELETE FROM bso WHERE userid = ? AND collection = ? "
                          "AND id IN (" + in_placeholders(ids.size()) + ")");
                statement.bind_int(1, static_cast<std::int64_t>(user_id));
                statement.bind_int(2, collection_id);
                int index = 3;
                for (const auto& id : ids) {
                    statement.bind_text(index++, id);
                }
                statement.execute();
            }
            update_collection(user_id, collection_id, collection);
            return timestamp_;
        });
    }

    std::expected<PaginatedBsos, DbError> get_bsos(
        const GetBsosParams& params) override {
        return guard([&]() -> std::expected<PaginatedBsos, DbError> {
            return query_bsos(params, true);
        });
    }

    std::expected<PaginatedIds, DbError> get_bso_ids(
        const GetBsosParams& params) override {
        return guard([&]() -> std::expected<PaginatedIds, DbError> {
            const std::int64_t collection_id = require_collection_id(params.collection);
            std::string sql =
                "SELECT id, modified FROM bso WHERE userid = ? AND collection = ? "
                "AND ttl > ?";
            std::vector<BindValue> bindings;
            append_filters(params, sql, bindings);

            const std::int64_t limit =
                params.limit.has_value() ? static_cast<std::int64_t>(*params.limit)
                                         : kDefaultLimit;
            const std::int64_t fetch = limit > 0 ? limit + 1 : 0;
            sql += " ORDER BY ";
            sql += order_clause(params.sort);
            sql += " LIMIT ? OFFSET ?";

            Statement statement(db(), sql);
            int index = 1;
            statement.bind_int(index++, static_cast<std::int64_t>(params.user_id));
            statement.bind_int(index++, collection_id);
            statement.bind_int(index++, timestamp_.as_i64());
            index = apply_filters(statement, index, bindings);
            statement.bind_int(index++, fetch);
            statement.bind_int(index++, static_cast<std::int64_t>(
                                           params.offset.has_value() ? params.offset->offset
                                                                     : 0));

            std::vector<std::string> ids;
            std::vector<std::int64_t> modified;
            while (statement.next()) {
                ids.push_back(statement.column_text(0));
                modified.push_back(statement.column_int64(1));
            }

            PaginatedIds page;
            std::optional<std::string> next;
            if (limit >= 0 && static_cast<std::int64_t>(ids.size()) > limit) {
                ids.pop_back();
                modified.pop_back();
                next = encode_next_offset(
                    params.sort,
                    params.offset.has_value() ? params.offset->offset : 0,
                    params.offset.has_value() && params.offset->timestamp.has_value()
                        ? std::optional<std::int64_t>(params.offset->timestamp->as_i64())
                        : std::nullopt,
                    modified);
            } else if (limit == 0) {
                next = encode_next_offset(
                    params.sort,
                    params.offset.has_value() ? params.offset->offset : 0,
                    params.offset.has_value() && params.offset->timestamp.has_value()
                        ? std::optional<std::int64_t>(params.offset->timestamp->as_i64())
                        : std::nullopt,
                    {});
            }
            page.items = std::move(ids);
            page.offset = std::move(next);
            return page;
        });
    }

    std::expected<std::optional<Bso>, DbError> get_bso(
        std::uint64_t user_id, const std::string& collection,
        const std::string& id) override {
        return guard([&]() -> std::expected<std::optional<Bso>, DbError> {
            const std::int64_t collection_id = require_collection_id(collection);
            Statement statement(
                db(),
                "SELECT id, modified, payload, sortindex, ttl FROM bso "
                "WHERE userid = ? AND collection = ? AND id = ? AND ttl > ?");
            statement.bind_int(1, static_cast<std::int64_t>(user_id));
            statement.bind_int(2, collection_id);
            statement.bind_text(3, id);
            statement.bind_int(4, timestamp_.as_i64());
            if (!statement.next()) {
                return std::optional<Bso>{};
            }
            auto modified = SyncTimestamp::from_i64(statement.column_int64(1));
            if (!modified.has_value()) {
                throw DbFailure(DbError::internal(modified.error()));
            }
            Bso bso;
            bso.id = statement.column_text(0);
            bso.modified = *modified;
            bso.payload = statement.column_text(2);
            if (auto sortindex = statement.column_opt_int64(3); sortindex.has_value()) {
                bso.sortindex = static_cast<std::int32_t>(*sortindex);
            }
            bso.expiry = statement.column_int64(4);
            return std::optional<Bso>(std::move(bso));
        });
    }

    std::expected<SyncTimestamp, DbError> get_bso_timestamp(
        std::uint64_t user_id, const std::string& collection,
        const std::string& id) override {
        return guard([&]() -> std::expected<SyncTimestamp, DbError> {
            const std::int64_t collection_id = require_collection_id(collection);
            Statement statement(db(),
                                "SELECT modified FROM bso "
                                "WHERE userid = ? AND collection = ? AND id = ?");
            statement.bind_int(1, static_cast<std::int64_t>(user_id));
            statement.bind_int(2, collection_id);
            statement.bind_text(3, id);
            if (!statement.next()) {
                return SyncTimestamp::zero();
            }
            auto modified = SyncTimestamp::from_i64(statement.column_int64(0));
            if (!modified.has_value()) {
                throw DbFailure(DbError::internal(modified.error()));
            }
            return *modified;
        });
    }

    std::expected<SyncTimestamp, DbError> put_bso(
        const PutBsoParams& params) override {
        return guard([&]() -> std::expected<SyncTimestamp, DbError> {
            return put_bso_inner(params);
        });
    }

    std::expected<SyncTimestamp, DbError> post_bsos(
        std::uint64_t user_id, const std::string& collection,
        const std::vector<PostBso>& bsos) override {
        return guard([&]() -> std::expected<SyncTimestamp, DbError> {
            const std::int64_t collection_id =
                get_or_create_collection_id(collection);
            for (const auto& bso : bsos) {
                put_bso_inner(PutBsoParams{
                    .user_id = user_id,
                    .collection = collection,
                    .id = bso.id,
                    .sortindex = bso.sortindex,
                    .payload = bso.payload,
                    .payload_size = bso.payload_size,
                    .ttl = bso.ttl,
                });
            }
            update_collection(user_id, collection_id, collection);
            return timestamp_;
        });
    }

    std::expected<SyncTimestamp, DbError> delete_bso(
        std::uint64_t user_id, const std::string& collection,
        const std::string& id) override {
        return guard([&]() -> std::expected<SyncTimestamp, DbError> {
            const std::int64_t collection_id = require_collection_id(collection);
            Statement statement(db(),
                                "DELETE FROM bso WHERE userid = ? AND collection = ? "
                                "AND id = ? AND ttl > ?");
            statement.bind_int(1, static_cast<std::int64_t>(user_id));
            statement.bind_int(2, collection_id);
            statement.bind_text(3, id);
            statement.bind_int(4, timestamp_.as_i64());
            statement.execute();
            if (sqlite3_changes(db()) == 0) {
                throw DbFailure(DbError::bso_not_found());
            }
            update_collection(user_id, collection_id, collection);
            return timestamp_;
        });
    }

    std::expected<CreateBatchResult, DbError> create_batch(
        std::uint64_t user_id, const std::string& collection,
        const std::vector<PostBso>& bsos) override {
        return guard([&]() -> std::expected<CreateBatchResult, DbError> {
            const std::int64_t collection_id = require_collection_id(collection);
            std::int64_t batch_id = timestamp_.as_i64() +
                                    static_cast<std::int64_t>(user_id % 10);
            bool inserted = false;
            for (int attempt = 0; attempt < 5; ++attempt) {
                try {
                    Statement statement(
                        db(),
                        "INSERT INTO batch_uploads(batch, userid, collection) "
                        "VALUES(?, ?, ?)");
                    statement.bind_int(1, batch_id);
                    statement.bind_int(2, static_cast<std::int64_t>(user_id));
                    statement.bind_int(3, collection_id);
                    statement.execute();
                    inserted = true;
                    break;
                } catch (const SqliteConstraint&) {
                    ++batch_id;
                }
            }
            if (!inserted) {
                throw DbFailure(DbError::conflict());
            }

            CreateBatchResult batch{
                .id = encode_batch_id(batch_id),
                .size = check_quota(user_id, collection),
            };
            do_append(user_id, batch, bsos);
            return batch;
        });
    }

    std::expected<bool, DbError> validate_batch(
        std::uint64_t user_id, const std::string& collection,
        const std::string& batch_id) override {
        return guard([&]() -> std::expected<bool, DbError> {
            const std::int64_t decoded = decode_batch_id(batch_id);
            if (decoded + kBatchLifetime < timestamp_.as_i64()) {
                return false;
            }
            const std::int64_t collection_id = require_collection_id(collection);
            Statement statement(db(),
                                "SELECT 1 FROM batch_uploads "
                                "WHERE batch = ? AND userid = ? AND collection = ?");
            statement.bind_int(1, decoded);
            statement.bind_int(2, static_cast<std::int64_t>(user_id));
            statement.bind_int(3, collection_id);
            return statement.next();
        });
    }

    std::expected<void, DbError> append_to_batch(
        std::uint64_t user_id, const std::string& collection,
        const CreateBatchResult& batch, const std::vector<PostBso>& bsos) override {
        return guard([&]() -> std::expected<void, DbError> {
            if (!validate_batch_inner(user_id, collection, batch.id)) {
                throw DbFailure(DbError::batch_not_found());
            }
            CreateBatchResult updated = batch;
            updated.size = check_quota(user_id, collection);
            do_append(user_id, updated, bsos);
            return {};
        });
    }

    std::expected<std::optional<std::string>, DbError> get_batch(
        std::uint64_t user_id, const std::string& collection,
        const std::string& batch_id) override {
        return guard([&]() -> std::expected<std::optional<std::string>, DbError> {
            if (!validate_batch_inner(user_id, collection, batch_id)) {
                return std::optional<std::string>{};
            }
            return std::optional<std::string>(batch_id);
        });
    }

    std::expected<SyncTimestamp, DbError> commit_batch(
        std::uint64_t user_id, const std::string& collection,
        const std::string& batch_id) override {
        return guard([&]() -> std::expected<SyncTimestamp, DbError> {
            const std::int64_t decoded = decode_batch_id(batch_id);
            const std::int64_t collection_id = require_collection_id(collection);
            const std::int64_t now = timestamp_.as_i64();

            Statement select(
                db(),
                "SELECT id, sortindex, payload, ttl_offset FROM batch_upload_items "
                "WHERE batch = ? AND userid = ?");
            select.bind_int(1, decoded);
            select.bind_int(2, static_cast<std::int64_t>(user_id));

            struct Item {
                std::string id;
                std::optional<std::int64_t> sortindex;
                std::optional<std::string> payload;
                std::optional<std::int64_t> ttl_offset;
            };
            std::vector<Item> items;
            while (select.next()) {
                items.push_back(Item{
                    .id = select.column_text(0),
                    .sortindex = select.column_opt_int64(1),
                    .payload = select.column_opt_text(2),
                    .ttl_offset = select.column_opt_int64(3),
                });
            }

            for (const auto& item : items) {
                const bool has_sortindex = item.sortindex.has_value();
                const bool has_payload = item.payload.has_value();
                const bool has_ttl = item.ttl_offset.has_value();
                const bool touch_modified = has_payload || has_sortindex;
                const std::int64_t ttl =
                    has_ttl ? now + *item.ttl_offset * 1000 : kMaxTtl * 1000;

                Statement statement(
                    db(),
                    "INSERT INTO bso(userid, collection, id, sortindex, payload, "
                    "modified, ttl) VALUES(?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(userid, collection, id) DO UPDATE SET "
                    "sortindex = CASE WHEN ? THEN excluded.sortindex ELSE bso.sortindex END, "
                    "payload = CASE WHEN ? THEN excluded.payload ELSE bso.payload END, "
                    "ttl = CASE WHEN ? THEN excluded.ttl ELSE bso.ttl END, "
                    "modified = CASE WHEN ? THEN excluded.modified ELSE bso.modified END");
                statement.bind_int(1, static_cast<std::int64_t>(user_id));
                statement.bind_int(2, collection_id);
                statement.bind_text(3, item.id);
                statement.bind_opt_int(4, item.sortindex);
                statement.bind_text(5, item.payload.value_or(""));
                statement.bind_int(6, now);
                statement.bind_int(7, ttl);
                statement.bind_int(8, has_sortindex ? 1 : 0);
                statement.bind_int(9, has_payload ? 1 : 0);
                statement.bind_int(10, has_ttl ? 1 : 0);
                statement.bind_int(11, touch_modified ? 1 : 0);
                statement.execute();
            }

            update_collection(user_id, collection_id, collection);
            delete_batch_inner(user_id, collection_id, decoded);
            return timestamp_;
        });
    }

    std::expected<void, DbError> delete_batch(
        std::uint64_t user_id, const std::string& collection,
        const std::string& batch_id) override {
        return guard([&]() -> std::expected<void, DbError> {
            const std::int64_t decoded = decode_batch_id(batch_id);
            const std::int64_t collection_id = require_collection_id(collection);
            delete_batch_inner(user_id, collection_id, decoded);
            return {};
        });
    }

    std::expected<bool, DbError> check() override {
        return guard([&]() -> std::expected<bool, DbError> {
            Statement statement(db(), "SELECT 1");
            return statement.next();
        });
    }

  private:
    struct BindValue {
        enum class Type { Int, Text } type;
        std::int64_t int_value = 0;
        std::string text_value;
    };

    [[nodiscard]] sqlite3* db() { return connection_.db; }

    std::int64_t require_collection_id(const std::string& name) {
        Statement statement(db(), "SELECT id FROM collections WHERE name = ?");
        statement.bind_text(1, name);
        if (!statement.next()) {
            throw DbFailure(DbError::collection_not_found());
        }
        return statement.column_int64(0);
    }

    std::int64_t get_or_create_collection_id(const std::string& name) {
        try {
            return require_collection_id(name);
        } catch (const DbFailure& failure) {
            if (!failure.error().is_collection_not_found()) {
                throw;
            }
        }
        if (!write_transaction_) {
            throw DbFailure(DbError::internal("Can't escalate read-lock to write-lock"));
        }
        Statement insert(db(), "INSERT INTO collections(name) VALUES(?)");
        insert.bind_text(1, name);
        insert.execute();
        const std::int64_t id = sqlite3_last_insert_rowid(db());
        if (id < kFirstCustomCollectionId) {
            throw DbFailure(DbError::internal("create_collection id below reserved range"));
        }
        return id;
    }

    void erect_tombstone(std::uint64_t user_id) {
        Statement statement(
            db(),
            "INSERT INTO user_collections(userid, collection, last_modified) "
            "VALUES(?, ?, ?) ON CONFLICT(userid, collection) DO UPDATE SET "
            "last_modified = excluded.last_modified");
        statement.bind_int(1, static_cast<std::int64_t>(user_id));
        statement.bind_int(2, kTombstoneCollection);
        statement.bind_int(3, timestamp_.as_i64());
        statement.execute();
    }

    std::optional<std::size_t> check_quota(std::uint64_t user_id,
                                           const std::string& /*collection*/) {
        if (!quota_.enabled) {
            return std::nullopt;
        }
        const QuotaUsage usage = quota_usage_inner(user_id);
        if (usage.total_bytes >= quota_.limit) {
            if (quota_.enforced) {
                throw DbFailure(DbError::quota());
            }
        }
        return static_cast<std::size_t>(usage.total_bytes);
    }

    QuotaUsage quota_usage_inner(std::uint64_t user_id) {
        Statement statement(
            db(),
            "SELECT COALESCE(SUM(COALESCE(total_bytes, 0)), 0), "
            "COALESCE(SUM(COALESCE(\"count\", 0)), 0) "
            "FROM user_collections WHERE userid = ?");
        statement.bind_int(1, static_cast<std::int64_t>(user_id));
        if (!statement.next()) {
            return QuotaUsage{};
        }
        return QuotaUsage{
            .total_bytes = static_cast<std::uint64_t>(statement.column_int64(0)),
            .count = static_cast<std::int32_t>(statement.column_int64(1)),
        };
    }

    SyncTimestamp get_storage_timestamp_inner(std::uint64_t user_id) {
        Statement statement(db(),
                            "SELECT COALESCE(MAX(last_modified), 0) "
                            "FROM user_collections WHERE userid = ?");
        statement.bind_int(1, static_cast<std::int64_t>(user_id));
        if (!statement.next()) {
            return SyncTimestamp::zero();
        }
        auto modified = SyncTimestamp::from_i64(statement.column_int64(0));
        if (!modified.has_value()) {
            throw DbFailure(DbError::internal(modified.error()));
        }
        return *modified;
    }

    void update_collection(std::uint64_t user_id, std::int64_t collection_id,
                           const std::string& /*collection*/) {
        QuotaUsage usage{};
        if (quota_.enabled) {
            Statement statement(db(),
                                "SELECT COALESCE(SUM(LENGTH(payload)), 0), COUNT(*) "
                                "FROM bso WHERE userid = ? AND collection = ? AND ttl > ?");
            statement.bind_int(1, static_cast<std::int64_t>(user_id));
            statement.bind_int(2, collection_id);
            statement.bind_int(3, timestamp_.as_i64());
            if (statement.next()) {
                usage.total_bytes =
                    static_cast<std::uint64_t>(statement.column_int64(0));
                usage.count = static_cast<std::int32_t>(statement.column_int64(1));
            }
        }

        Statement statement(
            db(),
            "INSERT INTO user_collections(userid, collection, last_modified, "
            "total_bytes, \"count\") VALUES(?, ?, ?, ?, ?) "
            "ON CONFLICT(userid, collection) DO UPDATE SET "
            "last_modified = excluded.last_modified, "
            "total_bytes = excluded.total_bytes, \"count\" = excluded.\"count\"");
        statement.bind_int(1, static_cast<std::int64_t>(user_id));
        statement.bind_int(2, collection_id);
        statement.bind_int(3, timestamp_.as_i64());
        statement.bind_int(4, static_cast<std::int64_t>(usage.total_bytes));
        statement.bind_int(5, usage.count);
        statement.execute();
    }

    SyncTimestamp put_bso_inner(const PutBsoParams& params) {
        const std::int64_t collection_id =
            get_or_create_collection_id(params.collection);
        if (quota_.enabled) {
            const QuotaUsage usage = quota_usage_inner(params.user_id);
            if (usage.total_bytes >= quota_.limit) {
                if (quota_.enforced) {
                    throw DbFailure(DbError::quota());
                }
            }
        }

        const bool has_sortindex = params.sortindex.has_value();
        const bool has_payload = params.payload.has_value();
        const bool has_ttl = params.ttl.has_value();
        const bool touch_modified = has_payload || has_sortindex;
        const std::int64_t ttl = params.ttl.value_or(
                                     static_cast<std::uint32_t>(kDefaultBsoTtl)) *
                                 static_cast<std::int64_t>(1000);
        const std::int64_t expiry = timestamp_.as_i64() + ttl;

        Statement statement(
            db(),
            "INSERT INTO bso(userid, collection, id, sortindex, payload, modified, ttl) "
            "VALUES(?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(userid, collection, id) DO UPDATE SET "
            "sortindex = CASE WHEN ? THEN excluded.sortindex ELSE bso.sortindex END, "
            "payload = CASE WHEN ? THEN excluded.payload ELSE bso.payload END, "
            "ttl = CASE WHEN ? THEN excluded.ttl ELSE bso.ttl END, "
            "modified = CASE WHEN ? THEN excluded.modified ELSE bso.modified END");
        statement.bind_int(1, static_cast<std::int64_t>(params.user_id));
        statement.bind_int(2, collection_id);
        statement.bind_text(3, params.id);
        statement.bind_opt_int(4, has_sortindex
                                     ? std::optional<std::int64_t>(*params.sortindex)
                                     : std::nullopt);
        statement.bind_text(5, params.payload.value_or(""));
        statement.bind_int(6, timestamp_.as_i64());
        statement.bind_int(7, expiry);
        statement.bind_int(8, has_sortindex ? 1 : 0);
        statement.bind_int(9, has_payload ? 1 : 0);
        statement.bind_int(10, has_ttl ? 1 : 0);
        statement.bind_int(11, touch_modified ? 1 : 0);
        statement.execute();

        update_collection(params.user_id, collection_id, params.collection);
        return timestamp_;
    }

    void append_filters(const GetBsosParams& params, std::string& sql,
                        std::vector<BindValue>& bindings) {
        if (params.offset.has_value() && params.offset->timestamp.has_value()) {
            const std::int64_t bound = params.offset->timestamp->as_i64();
            if (params.sort == Sorting::Oldest) {
                sql += " AND modified >= ?";
            } else if (params.sort != Sorting::Index) {
                sql += " AND modified <= ?";
            }
            bindings.push_back(BindValue{BindValue::Type::Int, bound, {}});
        }
        if (params.older.has_value()) {
            sql += " AND modified < ?";
            bindings.push_back(
                BindValue{BindValue::Type::Int, params.older->as_i64(), {}});
        }
        if (params.newer.has_value()) {
            sql += " AND modified > ?";
            bindings.push_back(
                BindValue{BindValue::Type::Int, params.newer->as_i64(), {}});
        }
        if (!params.ids.empty()) {
            sql += " AND id IN (" + in_placeholders(params.ids.size()) + ")";
            for (const auto& id : params.ids) {
                bindings.push_back(BindValue{BindValue::Type::Text, 0, id});
            }
        }
    }

    int apply_filters(Statement& statement, int index,
                      const std::vector<BindValue>& bindings) {
        for (const auto& binding : bindings) {
            if (binding.type == BindValue::Type::Int) {
                statement.bind_int(index++, binding.int_value);
            } else {
                statement.bind_text(index++, binding.text_value);
            }
        }
        return index;
    }

    static std::string_view order_clause(Sorting sort) {
        switch (sort) {
            case Sorting::Index:
                return "sortindex DESC";
            case Sorting::Oldest:
                return "modified ASC, id ASC";
            case Sorting::Newest:
            case Sorting::None:
                break;
        }
        return "modified DESC, id DESC";
    }

    PaginatedBsos query_bsos(const GetBsosParams& params, bool /*full*/) {
        const std::int64_t collection_id = require_collection_id(params.collection);
        std::string sql =
            "SELECT id, modified, payload, sortindex, ttl FROM bso "
            "WHERE userid = ? AND collection = ? AND ttl > ?";
        std::vector<BindValue> bindings;
        append_filters(params, sql, bindings);

        const std::int64_t limit =
            params.limit.has_value() ? static_cast<std::int64_t>(*params.limit)
                                     : kDefaultLimit;
        const std::int64_t fetch = limit > 0 ? limit + 1 : 0;
        sql += " ORDER BY ";
        sql += order_clause(params.sort);
        sql += " LIMIT ? OFFSET ?";

        Statement statement(db(), sql);
        int index = 1;
        statement.bind_int(index++, static_cast<std::int64_t>(params.user_id));
        statement.bind_int(index++, collection_id);
        statement.bind_int(index++, timestamp_.as_i64());
        index = apply_filters(statement, index, bindings);
        statement.bind_int(index++, fetch);
        statement.bind_int(index++,
                           static_cast<std::int64_t>(params.offset.has_value()
                                                         ? params.offset->offset
                                                         : 0));

        std::vector<Bso> items;
        while (statement.next()) {
            auto modified = SyncTimestamp::from_i64(statement.column_int64(1));
            if (!modified.has_value()) {
                throw DbFailure(DbError::internal(modified.error()));
            }
            Bso bso;
            bso.id = statement.column_text(0);
            bso.modified = *modified;
            bso.payload = statement.column_text(2);
            if (auto sortindex = statement.column_opt_int64(3); sortindex.has_value()) {
                bso.sortindex = static_cast<std::int32_t>(*sortindex);
            }
            bso.expiry = statement.column_int64(4);
            items.push_back(std::move(bso));
        }

        PaginatedBsos page;
        std::optional<std::string> next;
        const std::uint64_t previous_offset =
            params.offset.has_value() ? params.offset->offset : 0;
        const std::optional<std::int64_t> previous_timestamp =
            params.offset.has_value() && params.offset->timestamp.has_value()
                ? std::optional<std::int64_t>(params.offset->timestamp->as_i64())
                : std::nullopt;

        if (limit >= 0 && static_cast<std::int64_t>(items.size()) > limit) {
            items.pop_back();
            std::vector<std::int64_t> modified;
            modified.reserve(items.size());
            for (const auto& item : items) {
                modified.push_back(item.modified.as_i64());
            }
            next = encode_next_offset(params.sort, previous_offset,
                                      previous_timestamp, modified);
        } else if (limit == 0) {
            next = encode_next_offset(params.sort, previous_offset,
                                      previous_timestamp, {});
        }

        page.items = std::move(items);
        page.offset = std::move(next);
        return page;
    }

    bool validate_batch_inner(std::uint64_t user_id, const std::string& collection,
                              const std::string& batch_id) {
        const std::int64_t decoded = decode_batch_id(batch_id);
        if (decoded + kBatchLifetime < timestamp_.as_i64()) {
            return false;
        }
        const std::int64_t collection_id = require_collection_id(collection);
        Statement statement(db(),
                            "SELECT 1 FROM batch_uploads "
                            "WHERE batch = ? AND userid = ? AND collection = ?");
        statement.bind_int(1, decoded);
        statement.bind_int(2, static_cast<std::int64_t>(user_id));
        statement.bind_int(3, collection_id);
        return statement.next();
    }

    void do_append(std::uint64_t user_id, const CreateBatchResult& batch,
                   const std::vector<PostBso>& bsos) {
        const std::int64_t batch_id = decode_batch_id(batch.id);

        if (quota_.enabled && batch.size.has_value()) {
            std::size_t running_size = 0;
            std::vector<std::string> incoming_ids;
            incoming_ids.reserve(bsos.size());
            for (const auto& bso : bsos) {
                if (bso.payload.has_value()) {
                    running_size += bso.payload->size();
                }
                incoming_ids.push_back(bso.id);
            }

            std::string sql =
                "SELECT COALESCE(SUM(LENGTH(payload)), 0) FROM batch_upload_items "
                "WHERE batch = ? AND userid = ?";
            if (!incoming_ids.empty()) {
                sql += " AND id NOT IN (" + in_placeholders(incoming_ids.size()) + ")";
            }
            Statement pending(db(), sql);
            int index = 1;
            pending.bind_int(index++, batch_id);
            pending.bind_int(index++, static_cast<std::int64_t>(user_id));
            for (const auto& id : incoming_ids) {
                pending.bind_text(index++, id);
            }
            std::size_t pending_size = 0;
            if (pending.next()) {
                pending_size = static_cast<std::size_t>(pending.column_int64(0));
            }

            const std::size_t projected = *batch.size + pending_size + running_size;
            if (projected >= quota_.limit) {
                if (quota_.enforced) {
                    throw DbFailure(DbError::quota());
                }
            }
        }

        for (const auto& bso : bsos) {
            Statement statement(
                db(),
                "INSERT INTO batch_upload_items(batch, userid, id, sortindex, payload, "
                "ttl_offset) VALUES(?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(batch, userid, id) DO UPDATE SET "
                "sortindex = excluded.sortindex, payload = excluded.payload, "
                "ttl_offset = excluded.ttl_offset");
            statement.bind_int(1, batch_id);
            statement.bind_int(2, static_cast<std::int64_t>(user_id));
            statement.bind_text(3, bso.id);
            statement.bind_opt_int(
                4, bso.sortindex.has_value()
                       ? std::optional<std::int64_t>(*bso.sortindex)
                       : std::nullopt);
            statement.bind_opt_text(5, bso.payload);
            statement.bind_opt_int(6, bso.ttl.has_value()
                                         ? std::optional<std::int64_t>(*bso.ttl)
                                         : std::nullopt);
            statement.execute();
        }
    }

    void delete_batch_inner(std::uint64_t user_id, std::int64_t collection_id,
                            std::int64_t batch_id) {
        Statement uploads(
            db(),
            "DELETE FROM batch_uploads WHERE batch = ? AND userid = ? "
            "AND collection = ?");
        uploads.bind_int(1, batch_id);
        uploads.bind_int(2, static_cast<std::int64_t>(user_id));
        uploads.bind_int(3, collection_id);
        uploads.execute();

        Statement items(db(),
                        "DELETE FROM batch_upload_items WHERE batch = ? AND userid = ?");
        items.bind_int(1, batch_id);
        items.bind_int(2, static_cast<std::int64_t>(user_id));
        items.execute();
    }

    Connection connection_;
    QuotaConfig quota_;
    SyncTimestamp timestamp_;
    bool in_transaction_ = false;
    bool write_transaction_ = false;
};

const char* kSchema = R"SQL(
CREATE TABLE IF NOT EXISTS collections (
    id   INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL
);
CREATE TABLE IF NOT EXISTS bso (
    userid     INTEGER NOT NULL,
    collection INTEGER NOT NULL,
    id         TEXT    NOT NULL,
    sortindex  INTEGER,
    payload    TEXT    NOT NULL DEFAULT '',
    modified   INTEGER NOT NULL,
    ttl        INTEGER NOT NULL DEFAULT 3153600000000,
    PRIMARY KEY (userid, collection, id)
);
CREATE INDEX IF NOT EXISTS bso_expiry_idx ON bso (ttl);
CREATE INDEX IF NOT EXISTS bso_usr_col_mod_idx ON bso (userid, collection, modified);
CREATE TABLE IF NOT EXISTS user_collections (
    userid        INTEGER NOT NULL,
    collection    INTEGER NOT NULL,
    last_modified INTEGER NOT NULL,
    total_bytes   INTEGER,
    "count"       INTEGER,
    PRIMARY KEY (userid, collection)
);
CREATE TABLE IF NOT EXISTS batch_uploads (
    batch      INTEGER NOT NULL,
    userid     INTEGER NOT NULL,
    collection INTEGER NOT NULL,
    PRIMARY KEY (batch, userid)
);
CREATE TABLE IF NOT EXISTS batch_upload_items (
    batch      INTEGER NOT NULL,
    userid     INTEGER NOT NULL,
    id         TEXT    NOT NULL,
    sortindex  INTEGER,
    payload    TEXT,
    ttl_offset INTEGER,
    PRIMARY KEY (batch, userid, id)
);
INSERT OR IGNORE INTO collections (id, name) VALUES
    ( 1, 'clients'), ( 2, 'crypto'), ( 3, 'forms'), ( 4, 'history'),
    ( 5, 'keys'), ( 6, 'meta'), ( 7, 'bookmarks'), ( 8, 'prefs'),
    ( 9, 'tabs'), (10, 'passwords'), (11, 'addons'), (12, 'addresses'),
    (13, 'creditcards'), (100, '');
)SQL";

}  // namespace

SqliteStorageDb::SqliteStorageDb(std::string path, QuotaConfig quota)
    : path_(std::move(path)), quota_(quota) {}

SqliteStorageDb::~SqliteStorageDb() = default;

std::expected<void, DbError> SqliteStorageDb::initialize() {
    return guard([&]() -> std::expected<void, DbError> {
        Connection connection = open_connection(path_, true);
        exec(connection.db, "PRAGMA journal_mode = WAL");
        exec(connection.db, "PRAGMA synchronous = NORMAL");
        exec(connection.db, kSchema);
        return {};
    });
}

std::unique_ptr<DbSession> SqliteStorageDb::open_session() {
    return std::make_unique<SqliteSession>(path_, quota_);
}

bool SqliteStorageDb::healthy() {
    try {
        Connection connection = open_connection(path_, false);
        Statement statement(connection.db, "SELECT 1");
        return statement.next();
    } catch (const std::exception&) {
        return false;
    }
}

std::expected<SyncTimestamp, DbError> DbSession::extract_resource(
    std::uint64_t user_id, const std::optional<std::string>& collection,
    const std::optional<std::string>& bso) {
    if (!collection.has_value()) {
        return get_storage_timestamp(user_id);
    }
    if (!bso.has_value()) {
        auto result = get_collection_timestamp(user_id, *collection);
        if (!result.has_value() && result.error().is_collection_not_found()) {
            return SyncTimestamp::zero();
        }
        return result;
    }
    auto result = get_bso_timestamp(user_id, *collection, *bso);
    if (!result.has_value() && result.error().is_collection_not_found()) {
        return SyncTimestamp::zero();
    }
    return result;
}

}  // namespace ffsync
