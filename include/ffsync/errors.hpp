// SPDX-License-Identifier: MPL-2.0
//
// Error model shared by the storage database, the authentication layer and
// the HTTP handlers.
//
// Sync 1.5 clients expect the legacy Weave error codes in the response body,
// not descriptive JSON, so every error carries both an HTTP status and a Weave
// code.

#pragma once

#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

namespace ffsync {

// Legacy Weave error codes.
enum class WeaveCode : int {
    Unknown = 0,
    IllegalMethod = 1,
    MalformedJson = 6,
    InvalidWbo = 8,
    OverQuota = 14,
    SizeLimitExceeded = 17,
};

enum class DbErrorKind {
    CollectionNotFound,
    BsoNotFound,
    BatchNotFound,
    Conflict,
    Quota,
    Internal,
};

class DbError {
  public:
    DbError(DbErrorKind kind, std::string message = {});

    [[nodiscard]] static DbError collection_not_found();
    [[nodiscard]] static DbError bso_not_found();
    [[nodiscard]] static DbError batch_not_found();
    [[nodiscard]] static DbError conflict();
    [[nodiscard]] static DbError quota();
    [[nodiscard]] static DbError internal(std::string message);

    [[nodiscard]] DbErrorKind kind() const { return kind_; }
    [[nodiscard]] int http_status() const;
    [[nodiscard]] WeaveCode weave_code() const;
    [[nodiscard]] const std::string& message() const { return message_; }

    [[nodiscard]] bool is_collection_not_found() const {
        return kind_ == DbErrorKind::CollectionNotFound;
    }
    [[nodiscard]] bool is_bso_not_found() const { return kind_ == DbErrorKind::BsoNotFound; }
    [[nodiscard]] bool is_batch_not_found() const { return kind_ == DbErrorKind::BatchNotFound; }
    [[nodiscard]] bool is_conflict() const { return kind_ == DbErrorKind::Conflict; }
    [[nodiscard]] bool is_quota() const { return kind_ == DbErrorKind::Quota; }

    [[nodiscard]] std::string to_string() const;

  private:
    DbErrorKind kind_;
    std::string message_;
};

enum class ApiErrorKind {
    Auth,
    Validation,
    Db,
    Internal,
    NotFound,
};

class ApiError {
  public:
    ApiError(ApiErrorKind kind, int status, WeaveCode weave_code, std::string message);

    [[nodiscard]] static ApiError unauthorized(std::string message);
    [[nodiscard]] static ApiError validation(std::string message);
    [[nodiscard]] static ApiError size_limit_exceeded(std::string message);
    [[nodiscard]] static ApiError over_quota(std::string message);
    [[nodiscard]] static ApiError internal(std::string message);
    [[nodiscard]] static ApiError not_found(std::string message);
    [[nodiscard]] static ApiError from_db(const DbError& error);

    [[nodiscard]] ApiErrorKind kind() const { return kind_; }
    [[nodiscard]] int status() const { return status_; }
    [[nodiscard]] WeaveCode weave_code() const { return weave_code_; }
    [[nodiscard]] const std::string& message() const { return message_; }

    [[nodiscard]] bool is_collection_not_found() const;
    [[nodiscard]] bool is_bso_not_found() const;
    [[nodiscard]] bool is_conflict() const;
    [[nodiscard]] bool is_quota() const;

    // Body of a Sync 1.5 error response: the legacy Weave code as a bare JSON
    // number.
    [[nodiscard]] nlohmann::json to_json() const;

  private:
    ApiErrorKind kind_;
    int status_;
    WeaveCode weave_code_;
    std::string message_;
};

}  // namespace ffsync
