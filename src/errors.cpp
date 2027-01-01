// SPDX-License-Identifier: MPL-2.0

#include "errors.hpp"

#include <utility>

namespace ffsync {

DbError::DbError(DbErrorKind kind, std::string message) : m_kind(kind), m_message(std::move(message)) {}

DbError DbError::collection_not_found() {
  return DbError(DbErrorKind::CollectionNotFound, "Specified collection does not exist");
}

DbError DbError::bso_not_found() { return DbError(DbErrorKind::BsoNotFound, "Specified bso does not exist"); }

DbError DbError::batch_not_found() { return DbError(DbErrorKind::BatchNotFound, "Specified batch does not exist"); }

DbError DbError::conflict() { return DbError(DbErrorKind::Conflict, "An attempt at a conflicting write"); }

DbError DbError::quota() { return DbError(DbErrorKind::Quota, "User over quota"); }

DbError DbError::size_limit(std::string message) {
  return DbError(DbErrorKind::SizeLimit, std::move(message));
}

DbError DbError::internal(std::string message) { return DbError(DbErrorKind::Internal, std::move(message)); }

int DbError::http_status() const {
  switch (m_kind) {
  case DbErrorKind::CollectionNotFound:
  case DbErrorKind::BsoNotFound:
    return 404;
  case DbErrorKind::BatchNotFound:
    // Matches the Python implementation (400 rather than 404).
    return 400;
  case DbErrorKind::Conflict:
    // The protocol says 409, but deployed clients mishandle it.
    return 503;
  case DbErrorKind::Quota:
    return 403;
  case DbErrorKind::SizeLimit:
    return 413;
  case DbErrorKind::Internal:
    return 500;
  }
  return 500;
}

WeaveCode DbError::weave_code() const {
  if (m_kind == DbErrorKind::Quota) {
    return WeaveCode::OverQuota;
  }
  if (m_kind == DbErrorKind::SizeLimit) {
    return WeaveCode::SizeLimitExceeded;
  }
  return WeaveCode::Unknown;
}

std::string DbError::to_string() const {
  if (m_message.empty()) {
    return "database error";
  }
  return m_message;
}

ApiError::ApiError(ApiErrorKind kind, int status, WeaveCode weave_code, std::string message, int retry_after_seconds)
    : m_kind(kind), m_status(status), m_weave_code(weave_code), m_message(std::move(message)),
      m_retry_after_seconds(retry_after_seconds) {}

ApiError ApiError::unauthorized(std::string message) {
  return ApiError(ApiErrorKind::Auth, 401, WeaveCode::Unknown, std::move(message));
}

ApiError ApiError::too_many_requests(std::string message, int retry_after_seconds) {
  return ApiError(ApiErrorKind::RateLimit, 429, WeaveCode::Unknown, std::move(message), retry_after_seconds);
}

ApiError ApiError::validation(std::string message) {
  return ApiError(ApiErrorKind::Validation, 400, WeaveCode::Unknown, std::move(message));
}

ApiError ApiError::size_limit_exceeded(std::string message) {
  return ApiError(ApiErrorKind::Validation, 413, WeaveCode::SizeLimitExceeded, std::move(message));
}

ApiError ApiError::over_quota(std::string message) {
  return ApiError(ApiErrorKind::Validation, 403, WeaveCode::OverQuota, std::move(message));
}

ApiError ApiError::internal(std::string message) {
  return ApiError(ApiErrorKind::Internal, 500, WeaveCode::Unknown, std::move(message));
}

ApiError ApiError::not_found(std::string message) {
  return ApiError(ApiErrorKind::NotFound, 404, WeaveCode::Unknown, std::move(message));
}

ApiError ApiError::from_db(const DbError &error) {
  return ApiError(ApiErrorKind::Db, error.http_status(), error.weave_code(), error.to_string());
}

bool ApiError::is_collection_not_found() const {
  return m_kind == ApiErrorKind::Db && m_status == 404 && m_message == DbError::collection_not_found().message();
}

bool ApiError::is_bso_not_found() const {
  return m_kind == ApiErrorKind::Db && m_status == 404 && m_message == DbError::bso_not_found().message();
}

bool ApiError::is_conflict() const { return m_kind == ApiErrorKind::Db && m_status == 503; }

bool ApiError::is_quota() const { return m_weave_code == WeaveCode::OverQuota; }

nlohmann::json ApiError::to_json() const { return static_cast<int>(m_weave_code); }

} // namespace ffsync
