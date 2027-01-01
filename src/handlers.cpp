// SPDX-License-Identifier: MPL-2.0

#include "handlers.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "codec.hpp"
#include "hawk.hpp"
#include "login_throttle.hpp"

namespace ffsync {

static constexpr double kOneKilobyte = 1024.0;
static constexpr std::int32_t kMaxSortindex = 999999999;
static constexpr std::int32_t kMinSortindex = -999999999;
static constexpr std::uint32_t kMaxTtl = 999999999;
static constexpr std::size_t kMaxIdLength = 64;
static constexpr std::size_t kMaxCollectionLength = 32;
static constexpr std::size_t kMaxIdsPerRequest = 100;
static constexpr std::int64_t kHawkLeewaySeconds = 60;

static std::int64_t now_seconds() {
  return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

static std::string host_without_port(std::string_view host) {
  const auto colon = host.rfind(':');
  return colon == std::string_view::npos ? std::string(host) : std::string(host.substr(0, colon));
}

static std::optional<std::uint16_t> port_from_host(std::string_view host, std::string_view scheme) {
  const auto colon = host.rfind(':');
  if (colon == std::string_view::npos) {
    return scheme == "https" ? 443 : 80;
  }
  std::uint32_t port = 0;
  const auto text = host.substr(colon + 1);
  const auto result = std::from_chars(text.data(), text.data() + text.size(), port);
  if (result.ec != std::errc{} || result.ptr != text.data() + text.size() || port > 65535) {
    return std::nullopt;
  }
  return static_cast<std::uint16_t>(port);
}

static std::string to_lower(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

static bool is_valid_id(std::string_view id) {
  if (id.empty() || id.size() > kMaxIdLength) {
    return false;
  }
  return std::all_of(id.begin(), id.end(), [](unsigned char c) { return c >= 0x20 && c <= 0x7E; });
}

static bool is_valid_collection(std::string_view collection) {
  if (collection.empty() || collection.size() > kMaxCollectionLength) {
    return false;
  }
  return std::all_of(collection.begin(), collection.end(), [](unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
           c == '-';
  });
}

static std::expected<std::string, ApiError> decode_segment(std::string_view segment) {
  auto decoded = http::url_decode(segment);
  if (!decoded.has_value()) {
    return std::unexpected(ApiError::validation("Invalid URL encoding"));
  }
  return *decoded;
}

static http::Response error_response(const ApiError &error) {
  auto response = http::Response::json(error.status(), error.to_json());
  if (error.is_conflict()) {
    response.set_header("Retry-After", "10");
  }
  if (error.retry_after_seconds() > 0) {
    response.set_header("Retry-After", std::to_string(error.retry_after_seconds()));
  }
  if (error.kind() == ApiErrorKind::Auth) {
    response.set_header("WWW-Authenticate", "Basic realm=\"ffsync\", charset=\"UTF-8\"");
  }
  return response;
}

static http::Response not_found_sync() { return http::Response::json(404, static_cast<int>(WeaveCode::Unknown)); }

static nlohmann::json timestamp_json(SyncTimestamp timestamp) { return timestamp.as_seconds(); }

static nlohmann::json bso_json(const Bso &bso) {
  nlohmann::json document{
      {"id", bso.id},
      {"modified", timestamp_json(bso.modified)},
      {"payload", bso.payload},
  };
  if (bso.sortindex.has_value()) {
    document["sortindex"] = *bso.sortindex;
  }
  return document;
}

static std::expected<http::Response, ApiError> db_error(const DbError &error) {
  return std::unexpected(ApiError::from_db(error));
}

// ---------------------------------------------------------------------------
// Query and body parsing
// ---------------------------------------------------------------------------

static std::expected<std::optional<std::int64_t>, ApiError> parse_optional_limit(const http::Request &request) {
  const auto value = request.query_param("limit");
  if (!value.has_value()) {
    return std::optional<std::int64_t>{};
  }
  std::int64_t parsed = 0;
  const auto result = std::from_chars(value->data(), value->data() + value->size(), parsed);
  if (result.ec != std::errc{} || result.ptr != value->data() + value->size() || parsed < -1) {
    return std::unexpected(ApiError::validation("Invalid limit"));
  }
  return std::optional<std::int64_t>(parsed);
}

static std::expected<Sorting, ApiError> parse_sort(const http::Request &request) {
  const auto value = request.query_param("sort");
  if (!value.has_value() || value->empty()) {
    return Sorting::None;
  }
  if (*value == "newest") {
    return Sorting::Newest;
  }
  if (*value == "oldest") {
    return Sorting::Oldest;
  }
  if (*value == "index") {
    return Sorting::Index;
  }
  return std::unexpected(ApiError::validation("Invalid sort order"));
}

static std::expected<std::vector<std::string>, ApiError> parse_ids(const http::Request &request) {
  const auto value = request.query_param("ids");
  if (!value.has_value()) {
    return std::vector<std::string>{};
  }
  std::vector<std::string> ids;
  std::size_t position = 0;
  while (position <= value->size()) {
    const auto comma = value->find(',', position);
    std::string_view entry = comma == std::string::npos ? std::string_view(*value).substr(position)
                                                        : std::string_view(*value).substr(position, comma - position);
    while (!entry.empty() && (entry.front() == ' ' || entry.front() == '\t')) {
      entry.remove_prefix(1);
    }
    while (!entry.empty() && (entry.back() == ' ' || entry.back() == '\t')) {
      entry.remove_suffix(1);
    }
    if (!entry.empty()) {
      ids.emplace_back(entry);
    }
    if (comma == std::string::npos) {
      break;
    }
    position = comma + 1;
  }
  if (ids.empty()) {
    return std::unexpected(ApiError::validation("No ids provided"));
  }
  if (ids.size() > kMaxIdsPerRequest) {
    return std::unexpected(ApiError::validation("Too many ids provided"));
  }
  for (const auto &id : ids) {
    if (!is_valid_id(id)) {
      return std::unexpected(ApiError::validation("Invalid id in ids"));
    }
  }
  return ids;
}

static std::expected<GetBsosParams, ApiError> parse_get_params(const http::Request &request, std::uint64_t user_id,
                                                               const std::string &collection) {
  GetBsosParams params;
  params.user_id = user_id;
  params.collection = collection;

  if (const auto value = request.query_param("newer"); value.has_value()) {
    auto timestamp = SyncTimestamp::from_header(*value);
    if (!timestamp.has_value()) {
      return std::unexpected(ApiError::validation("Invalid newer"));
    }
    params.newer = *timestamp;
  }
  if (const auto value = request.query_param("older"); value.has_value()) {
    auto timestamp = SyncTimestamp::from_header(*value);
    if (!timestamp.has_value()) {
      return std::unexpected(ApiError::validation("Invalid older"));
    }
    params.older = *timestamp;
  }

  auto sort = parse_sort(request);
  if (!sort.has_value()) {
    return std::unexpected(sort.error());
  }
  params.sort = *sort;

  auto limit = parse_optional_limit(request);
  if (!limit.has_value()) {
    return std::unexpected(limit.error());
  }
  params.limit = *limit;

  if (const auto value = request.query_param("offset"); value.has_value()) {
    auto offset = Offset::parse(*value);
    if (!offset.has_value()) {
      return std::unexpected(ApiError::validation("Invalid Offset"));
    }
    if (params.sort == Sorting::Index && offset->timestamp.has_value()) {
      return std::unexpected(ApiError::validation("Invalid Offset"));
    }
    if (params.sort != Sorting::Index && !offset->timestamp.has_value()) {
      return std::unexpected(ApiError::validation("Invalid Offset"));
    }
    if (params.sort != Sorting::Index && offset->timestamp.has_value()) {
      const std::int64_t bound = offset->timestamp->as_i64();
      if (params.newer.has_value() && bound < params.newer->as_i64()) {
        return std::unexpected(ApiError::validation("Invalid Offset"));
      }
      if (!params.newer.has_value() && params.older.has_value() && bound > params.older->as_i64()) {
        return std::unexpected(ApiError::validation("Invalid Offset"));
      }
    }
    params.offset = *offset;
  }

  auto ids = parse_ids(request);
  if (!ids.has_value()) {
    return std::unexpected(ids.error());
  }
  params.ids = std::move(*ids);
  params.full = request.query_param("full").has_value();
  return params;
}

static std::expected<std::string, ApiError> content_type(const http::Request &request) {
  const auto header = request.header("content-type");
  if (!header.has_value()) {
    return std::unexpected(ApiError(ApiErrorKind::Validation, 415, WeaveCode::Unknown, "Unreadable Content-Type"));
  }
  std::string value = to_lower(*header);
  const auto semicolon = value.find(';');
  if (semicolon != std::string::npos) {
    value = value.substr(0, semicolon);
  }
  while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) {
    value.pop_back();
  }
  if (value != "application/json" && value != "text/plain" && value != "application/newlines") {
    return std::unexpected(ApiError(ApiErrorKind::Validation, 415, WeaveCode::Unknown, "Invalid Content-Type"));
  }
  return value;
}

// True when the Accept header lists application/newlines as a media type.
static bool accepts_newlines(const http::Request &request) {
  const auto header = request.header("accept");
  if (!header.has_value()) {
    return false;
  }
  const std::string_view text = *header;
  std::size_t position = 0;
  while (position <= text.size()) {
    const auto comma = text.find(',', position);
    std::string_view item =
        comma == std::string_view::npos ? text.substr(position) : text.substr(position, comma - position);
    const auto semicolon = item.find(';');
    if (semicolon != std::string_view::npos) {
      item = item.substr(0, semicolon);
    }
    while (!item.empty() && (item.front() == ' ' || item.front() == '\t')) {
      item.remove_prefix(1);
    }
    while (!item.empty() && (item.back() == ' ' || item.back() == '\t')) {
      item.remove_suffix(1);
    }
    if (item == "application/newlines") {
      return true;
    }
    if (comma == std::string_view::npos) {
      break;
    }
    position = comma + 1;
  }
  return false;
}

struct HandlersParsedBso {
  std::string id;
  std::optional<std::int32_t> sortindex;
  std::optional<std::string> payload;
  std::optional<std::uint32_t> ttl;
  std::optional<std::string> collection;
};

static std::expected<HandlersParsedBso, std::string> parse_bso_object(const nlohmann::json &value, bool require_id) {
  if (!value.is_object()) {
    return std::unexpected("invalid json");
  }
  static const std::set<std::string, std::less<>> kValidKeys{"id",  "sortindex", "payload",
                                                             "ttl", "modified",  "collection"};
  for (const auto &[key, unused] : value.items()) {
    (void)unused;
    if (!kValidKeys.contains(key)) {
      return std::unexpected("unknown field " + key);
    }
  }

  HandlersParsedBso bso;
  if (value.contains("id")) {
    if (!value["id"].is_string()) {
      return std::unexpected("invalid json");
    }
    bso.id = value["id"].get<std::string>();
    if (!is_valid_id(bso.id)) {
      return std::unexpected("invalid bso: invalid id");
    }
  } else if (require_id) {
    return std::unexpected("missing id");
  }

  if (value.contains("sortindex") && !value["sortindex"].is_null()) {
    if (!value["sortindex"].is_number_integer()) {
      return std::unexpected("invalid json");
    }
    // Check the range on the original value: converting a large unsigned number
    // to int64 wraps around (e.g. 2^64-1 becomes -1).
    std::int64_t sortindex = 0;
    if (value["sortindex"].is_number_unsigned()) {
      const auto magnitude = value["sortindex"].get<std::uint64_t>();
      if (magnitude > static_cast<std::uint64_t>(kMaxSortindex)) {
        return std::unexpected("invalid bso: invalid sortindex");
      }
      sortindex = static_cast<std::int64_t>(magnitude);
    } else {
      sortindex = value["sortindex"].get<std::int64_t>();
      if (sortindex < kMinSortindex || sortindex > kMaxSortindex) {
        return std::unexpected("invalid bso: invalid sortindex");
      }
    }
    bso.sortindex = static_cast<std::int32_t>(sortindex);
  }
  if (value.contains("payload") && !value["payload"].is_null()) {
    if (!value["payload"].is_string()) {
      return std::unexpected("invalid json");
    }
    bso.payload = value["payload"].get<std::string>();
  }
  if (value.contains("ttl") && !value["ttl"].is_null()) {
    if (!value["ttl"].is_number_unsigned() && !value["ttl"].is_number_integer()) {
      return std::unexpected("invalid json");
    }
    std::int64_t ttl = 0;
    if (value["ttl"].is_number_unsigned()) {
      const auto magnitude = value["ttl"].get<std::uint64_t>();
      if (magnitude > static_cast<std::uint64_t>(kMaxTtl)) {
        return std::unexpected("invalid bso: invalid ttl");
      }
      ttl = static_cast<std::int64_t>(magnitude);
    } else {
      ttl = value["ttl"].get<std::int64_t>();
      if (ttl < 0 || ttl > static_cast<std::int64_t>(kMaxTtl)) {
        return std::unexpected("invalid bso: invalid ttl");
      }
    }
    bso.ttl = static_cast<std::uint32_t>(ttl);
  }
  if (value.contains("collection") && !value["collection"].is_null()) {
    if (!value["collection"].is_string()) {
      return std::unexpected("invalid json");
    }
    bso.collection = value["collection"].get<std::string>();
  }
  return bso;
}

static std::expected<HandlersParsedBso, ApiError> parse_single_bso(const http::Request &request,
                                                                   const ServerLimits &limits) {
  const auto type = content_type(request);
  if (!type.has_value()) {
    return std::unexpected(type.error());
  }
  if (*type == "application/newlines") {
    return std::unexpected(ApiError::validation("Content type error."));
  }
  const auto document = nlohmann::json::parse(request.body, nullptr, false);
  if (document.is_discarded()) {
    return std::unexpected(ApiError::validation("Invalid JSON in request body"));
  }
  auto bso = parse_bso_object(document, false);
  if (!bso.has_value()) {
    return std::unexpected(ApiError::validation(bso.error()));
  }
  if (bso->payload.has_value() && bso->payload->size() > limits.max_record_payload_bytes) {
    return std::unexpected(ApiError::size_limit_exceeded("payload too large"));
  }
  return *bso;
}

struct HandlersParsedBodies {
  std::vector<PostBso> valid;
  std::map<std::string, std::string> invalid;
};

static std::expected<HandlersParsedBodies, ApiError> parse_collection_bodies(const http::Request &request,
                                                                             const ServerLimits &limits) {
  const auto type = content_type(request);
  if (!type.has_value()) {
    return std::unexpected(type.error());
  }

  std::vector<nlohmann::json> documents;
  if (*type == "application/newlines") {
    std::string_view body = request.body;
    std::size_t position = 0;
    while (position < body.size()) {
      const auto newline = body.find('\n', position);
      std::string_view line =
          newline == std::string_view::npos ? body.substr(position) : body.substr(position, newline - position);
      position = newline == std::string_view::npos ? body.size() : newline + 1;
      if (!line.empty() && line.back() == '\r') {
        line.remove_suffix(1);
      }
      if (line.empty()) {
        // Blank lines carry no record (and an empty body means "no records").
        continue;
      }
      const auto document = nlohmann::json::parse(line, nullptr, false);
      if (document.is_discarded()) {
        return std::unexpected(ApiError::validation("Invalid JSON in request body"));
      }
      documents.push_back(document);
    }
  } else {
    const auto document = nlohmann::json::parse(request.body, nullptr, false);
    if (document.is_discarded() || !document.is_array()) {
      return std::unexpected(ApiError::validation("Invalid JSON in request body"));
    }
    documents = document.get<std::vector<nlohmann::json>>();
  }

  HandlersParsedBodies bodies;
  std::set<std::string> seen;
  std::size_t total_payload_size = 0;
  for (const auto &document : documents) {
    if (!document.is_object()) {
      return std::unexpected(ApiError::validation("Invalid JSON in request body"));
    }
    if (!document.contains("id") || !document["id"].is_string()) {
      return std::unexpected(ApiError::validation("Input BSO has no ID"));
    }
    const std::string id = document["id"].get<std::string>();
    if (!seen.insert(id).second) {
      return std::unexpected(ApiError::validation("Input BSO has duplicate ID"));
    }

    auto parsed = parse_bso_object(document, true);
    if (!parsed.has_value()) {
      bodies.invalid.emplace(id, parsed.error());
      continue;
    }
    const std::size_t payload_size = parsed->payload.has_value() ? parsed->payload->size() : 0;
    total_payload_size += payload_size;
    if (payload_size > limits.max_record_payload_bytes || total_payload_size > limits.max_post_bytes) {
      bodies.invalid.emplace(id, "retry bytes");
      continue;
    }
    bodies.valid.push_back(PostBso{
        .id = std::move(parsed->id),
        .sortindex = parsed->sortindex,
        .payload = std::move(parsed->payload),
        .payload_size = std::nullopt,
        .ttl = parsed->ttl,
    });
  }

  const std::int64_t overage = static_cast<std::int64_t>(bodies.valid.size()) - limits.max_post_records;
  for (std::int64_t i = 0; i < overage; ++i) {
    if (bodies.valid.empty()) {
      break;
    }
    bodies.invalid.emplace(bodies.valid.back().id, "retry bso");
    bodies.valid.pop_back();
  }
  return bodies;
}

static bool valid_batch_id(std::string_view id) {
  auto decoded = codec::base64_decode(id);
  if (!decoded.has_value()) {
    return false;
  }
  std::int64_t value = 0;
  const auto *begin = reinterpret_cast<const char *>(decoded->data());
  const auto *end = begin + decoded->size();
  const auto result = std::from_chars(begin, end, value);
  return result.ec == std::errc{} && result.ptr == end;
}

Application::Application(Settings settings, std::shared_ptr<StorageDb> storage,
                         std::shared_ptr<Authenticator> authenticator, std::shared_ptr<FxaService> fxa,
                         std::shared_ptr<LoginThrottle> login_throttle)
    : m_settings(std::move(settings)), m_storage(std::move(storage)), m_authenticator(std::move(authenticator)),
      m_fxa(std::move(fxa)), m_login_throttle(std::move(login_throttle)) {}

Application::~Application() = default;

http::Response Application::handle(const http::Request &request) {
  try {
    const auto segments = http::split_path(request.path);
    if (segments.empty()) {
      if (m_fxa != nullptr) {
        if (auto response = m_fxa->handle(request, segments); response.has_value()) {
          return *response;
        }
      }
      return http::Response::json(200, nlohmann::json{{"message", "ffsync"}});
    }
    if (segments.size() == 1) {
      if (segments[0] == "__heartbeat__") {
        return handle_heartbeat();
      }
      if (segments[0] == "__lbheartbeat__") {
        return handle_lbheartbeat();
      }
      if (segments[0] == "__version__") {
        return handle_version();
      }
    }
    if (segments[0] == "1.5") {
      return handle_storage(request, segments);
    }
    if (m_fxa != nullptr) {
      if (auto response = m_fxa->handle(request, segments); response.has_value()) {
        return *response;
      }
    }
    return http::Response::text(404, "Not Found");
  } catch (const std::exception &) {
    return http::Response::json(500, static_cast<int>(WeaveCode::Unknown));
  }
}

http::Response Application::handle_version() {
  return http::Response::json(200, nlohmann::json{
                                       {"source", "syncserver-cpp"},
                                       {"version", m_settings.version},
                                       {"commit", "unknown"},
                                   });
}

http::Response Application::handle_heartbeat() {
  nlohmann::json checklist;
  checklist["version"] = m_settings.version;
  checklist["quota"] = nlohmann::json{{"size", m_settings.limits.max_quota_limit},
                                      {"enabled", m_settings.enable_quota},
                                      {"enforced", m_settings.enforce_quota}};

  bool healthy = true;
  if (m_storage != nullptr && m_storage->healthy()) {
    checklist["database"] = "Ok";
  } else {
    checklist["database"] = "Err";
    healthy = false;
  }

  checklist["status"] = healthy ? "Ok" : "Err";
  return http::Response::json(healthy ? 200 : 503, checklist);
}

http::Response Application::handle_lbheartbeat() {
  return http::Response::json(200, nlohmann::json{
                                       {"active_connections", 0},
                                       {"idle_connections", 0},
                                   });
}

std::expected<UserIdentity, ApiError> Application::authenticate(const http::Request &request) const {
  const auto header = request.header("authorization");
  if (!header.has_value()) {
    return std::unexpected(ApiError::unauthorized("Missing Authorization header"));
  }

  if (header->starts_with("Hawk ")) {
    const auto host_header = request.header("host");
    if (!host_header.has_value()) {
      return std::unexpected(ApiError::unauthorized("Missing Host header"));
    }
    const auto port = port_from_host(*host_header, request.scheme);
    if (!port.has_value()) {
      return std::unexpected(ApiError::unauthorized("Invalid Host header"));
    }
    std::string resource = request.path;
    if (!request.query.empty()) {
      resource += "?" + request.query;
    }
    auto payload = hawk::authenticate(*header, request.method_text, host_without_port(*host_header), *port, resource,
                                      m_settings.master_secret, now_seconds(), kHawkLeewaySeconds, &m_nonce_cache,
                                      request.header("content-type").value_or(""), request.body);
    if (!payload.has_value()) {
      return std::unexpected(payload.error());
    }
    return UserIdentity{.username = "", .uid = payload->uid};
  }

  auto credentials = parse_basic_authorization(*header);
  if (!credentials.has_value()) {
    return std::unexpected(ApiError::unauthorized("Invalid Authorization header"));
  }
  if (m_authenticator == nullptr) {
    return std::unexpected(ApiError::internal("No authenticator configured"));
  }

  const std::string_view client_ip =
      request.remote_addr.empty() ? std::string_view("unknown") : std::string_view(request.remote_addr);
  if (m_login_throttle != nullptr) {
    const auto decision = m_login_throttle->check(client_ip, std::chrono::steady_clock::now());
    if (!decision.allowed) {
      return std::unexpected(ApiError::too_many_requests("Too many failed login attempts",
                                                         static_cast<int>(decision.retry_after.count())));
    }
  }

  auto identity = m_authenticator->authenticate(credentials->username(), credentials->password());
  if (!identity.has_value()) {
    if (m_login_throttle != nullptr) {
      m_login_throttle->record_failure(client_ip, std::chrono::steady_clock::now());
    }
    return identity;
  }
  if (m_login_throttle != nullptr) {
    m_login_throttle->record_success(client_ip);
  }
  return identity;
}

bool Application::path_identifies_user(std::string_view segment, const UserIdentity &identity) {
  std::uint64_t numeric = 0;
  const auto result = std::from_chars(segment.data(), segment.data() + segment.size(), numeric);
  if (result.ec == std::errc{} && result.ptr == segment.data() + segment.size()) {
    return numeric == identity.uid;
  }
  return segment == identity.username;
}

std::expected<Application::Precondition, ApiError> Application::parse_precondition(const http::Request &request) const {
  const auto modified = request.header("x-if-modified-since");
  const auto unmodified = request.header("x-if-unmodified-since");
  if (modified.has_value() && unmodified.has_value()) {
    return std::unexpected(ApiError::validation("conflicts with X-If-Modified-Since"));
  }
  const std::optional<std::string> value = modified.has_value() ? modified : unmodified;
  if (!value.has_value()) {
    return Precondition{};
  }
  auto timestamp = SyncTimestamp::from_header(*value);
  if (!timestamp.has_value()) {
    return std::unexpected(ApiError::validation(timestamp.error()));
  }
  Precondition precondition;
  precondition.timestamp = *timestamp;
  precondition.kind =
      modified.has_value() ? Precondition::Kind::IfModifiedSince : Precondition::Kind::IfUnmodifiedSince;
  return precondition;
}

http::Response Application::transact(const http::Request & /*request*/, std::uint64_t user_id,
                                     std::optional<std::string> collection, std::optional<std::string> bso,
                                     bool for_write, const Precondition &precondition,
                                     const TransactionAction &action) {
  std::unique_ptr<DbSession> session;
  try {
    session = m_storage->open_session();
  } catch (const std::exception &error) {
    return error_response(ApiError::internal(error.what()));
  }

  auto begun = session->begin(for_write);
  if (!begun.has_value()) {
    return error_response(ApiError::from_db(begun.error()));
  }

  auto resource = session->extract_resource(user_id, collection, bso);
  if (!resource.has_value()) {
    session->rollback();
    return error_response(ApiError::from_db(resource.error()));
  }

  if (precondition.kind == Precondition::Kind::IfModifiedSince && *resource <= precondition.timestamp) {
    session->rollback();
    auto response = http::Response::empty(304);
    response.set_header("X-Last-Modified", resource->as_header());
    return response;
  }
  if (precondition.kind == Precondition::Kind::IfUnmodifiedSince && *resource > precondition.timestamp) {
    session->rollback();
    auto response = http::Response::empty(412);
    response.set_header("X-Last-Modified", resource->as_header());
    return response;
  }

  auto result = action(*session);
  if (!result.has_value()) {
    session->rollback();
    return error_response(result.error());
  }
  if (result->status >= 400) {
    session->rollback();
    return *result;
  }
  auto committed = session->commit();
  if (!committed.has_value()) {
    return error_response(ApiError::from_db(committed.error()));
  }
  if (!result->has_header("x-last-modified")) {
    result->set_header("X-Last-Modified", resource->as_header());
  }
  return *result;
}

// ---------------------------------------------------------------------------
// Storage endpoints
// ---------------------------------------------------------------------------

http::Response Application::handle_storage(const http::Request &request, const std::vector<std::string> &segments) {
  if (segments.size() < 2) {
    return not_found_sync();
  }

  auto identity = authenticate(request);
  if (!identity.has_value()) {
    return error_response(identity.error());
  }

  auto user_id_text = decode_segment(segments[1]);
  if (!user_id_text.has_value()) {
    return error_response(user_id_text.error());
  }
  if (!path_identifies_user(*user_id_text, *identity)) {
    return error_response(ApiError::validation("conflicts with payload"));
  }
  const std::uint64_t user_id = identity->uid;

  if (segments.size() == 2) {
    if (request.method == http::Method::Delete) {
      return delete_all(request, user_id);
    }
    return not_found_sync();
  }

  if (segments.size() == 3 && segments[2] == "storage") {
    if (request.method == http::Method::Delete) {
      return delete_all(request, user_id);
    }
    return not_found_sync();
  }

  if (segments.size() == 4 && segments[2] == "info") {
    const std::string &name = segments[3];
    if (name == "collections") {
      return get_collections(request, user_id);
    }
    if (name == "collection_counts") {
      return get_collection_counts(request, user_id);
    }
    if (name == "collection_usage") {
      return get_collection_usage(request, user_id);
    }
    if (name == "configuration") {
      return get_configuration(request, user_id);
    }
    if (name == "quota") {
      return get_quota(request, user_id);
    }
    return not_found_sync();
  }

  if (segments[2] != "storage") {
    return not_found_sync();
  }

  if (segments.size() == 4) {
    auto collection = decode_segment(segments[3]);
    if (!collection.has_value()) {
      return error_response(collection.error());
    }
    if (!is_valid_collection(*collection)) {
      return not_found_sync();
    }
    switch (request.method) {
    case http::Method::Get:
      return get_collection(request, user_id, *collection);
    case http::Method::Post:
      return post_collection(request, user_id, *collection);
    case http::Method::Delete:
      return delete_collection(request, user_id, *collection);
    default:
      return not_found_sync();
    }
  }

  if (segments.size() == 5) {
    auto collection = decode_segment(segments[3]);
    auto bso = decode_segment(segments[4]);
    if (!collection.has_value()) {
      return error_response(collection.error());
    }
    if (!bso.has_value()) {
      return error_response(bso.error());
    }
    if (!is_valid_collection(*collection) || !is_valid_id(*bso)) {
      return not_found_sync();
    }
    switch (request.method) {
    case http::Method::Get:
      return get_bso(request, user_id, *collection, *bso);
    case http::Method::Put:
      return put_bso(request, user_id, *collection, *bso);
    case http::Method::Delete:
      return delete_bso(request, user_id, *collection, *bso);
    default:
      return not_found_sync();
    }
  }

  return not_found_sync();
}

http::Response Application::get_collections(const http::Request &request, std::uint64_t user_id) {
  auto precondition = parse_precondition(request);
  if (!precondition.has_value()) {
    return error_response(precondition.error());
  }
  return transact(request, user_id, std::nullopt, std::nullopt, false, *precondition,
                  [&](DbSession &session) -> std::expected<http::Response, ApiError> {
                    auto timestamps = session.get_collection_timestamps(user_id);
                    if (!timestamps.has_value()) {
                      return db_error(timestamps.error());
                    }
                    nlohmann::json body = nlohmann::json::object();
                    for (const auto &[name, timestamp] : *timestamps) {
                      body[name] = timestamp_json(timestamp);
                    }
                    auto response = http::Response::json(200, body);
                    response.set_header("X-Weave-Records", std::to_string(timestamps->size()));
                    return response;
                  });
}

http::Response Application::get_collection_counts(const http::Request &request, std::uint64_t user_id) {
  auto precondition = parse_precondition(request);
  if (!precondition.has_value()) {
    return error_response(precondition.error());
  }
  return transact(request, user_id, std::nullopt, std::nullopt, false, *precondition,
                  [&](DbSession &session) -> std::expected<http::Response, ApiError> {
                    auto counts = session.get_collection_counts(user_id);
                    if (!counts.has_value()) {
                      return db_error(counts.error());
                    }
                    nlohmann::json body = nlohmann::json::object();
                    for (const auto &[name, count] : *counts) {
                      body[name] = count;
                    }
                    auto response = http::Response::json(200, body);
                    response.set_header("X-Weave-Records", std::to_string(counts->size()));
                    return response;
                  });
}

http::Response Application::get_collection_usage(const http::Request &request, std::uint64_t user_id) {
  auto precondition = parse_precondition(request);
  if (!precondition.has_value()) {
    return error_response(precondition.error());
  }
  return transact(request, user_id, std::nullopt, std::nullopt, false, *precondition,
                  [&](DbSession &session) -> std::expected<http::Response, ApiError> {
                    auto usage = session.get_collection_usage(user_id);
                    if (!usage.has_value()) {
                      return db_error(usage.error());
                    }
                    nlohmann::json body = nlohmann::json::object();
                    for (const auto &[name, size] : *usage) {
                      body[name] = static_cast<double>(size) / kOneKilobyte;
                    }
                    auto response = http::Response::json(200, body);
                    response.set_header("X-Weave-Records", std::to_string(usage->size()));
                    return response;
                  });
}

http::Response Application::get_quota(const http::Request &request, std::uint64_t user_id) {
  auto precondition = parse_precondition(request);
  if (!precondition.has_value()) {
    return error_response(precondition.error());
  }
  return transact(request, user_id, std::nullopt, std::nullopt, false, *precondition,
                  [&](DbSession &session) -> std::expected<http::Response, ApiError> {
                    auto usage = session.get_storage_usage(user_id);
                    if (!usage.has_value()) {
                      return db_error(usage.error());
                    }
                    nlohmann::json body = nlohmann::json::array({static_cast<double>(*usage) / kOneKilobyte, nullptr});
                    return http::Response::json(200, body);
                  });
}

http::Response Application::get_configuration(const http::Request & /*request*/, std::uint64_t /*user_id*/) {
  auto response = http::Response::text(200, m_settings.limits_json(), "application/json");
  response.set_header("X-Last-Modified", "0.00");
  return response;
}

http::Response Application::delete_all(const http::Request &request, std::uint64_t user_id) {
  auto precondition = parse_precondition(request);
  if (!precondition.has_value()) {
    return error_response(precondition.error());
  }
  return transact(request, user_id, std::nullopt, std::nullopt, true, *precondition,
                  [&](DbSession &session) -> std::expected<http::Response, ApiError> {
                    auto deleted = session.delete_storage(user_id);
                    if (!deleted.has_value()) {
                      return db_error(deleted.error());
                    }
                    auto modified = session.get_storage_timestamp(user_id);
                    if (!modified.has_value()) {
                      return db_error(modified.error());
                    }
                    auto response = http::Response::json(200, nullptr);
                    response.set_header("X-Last-Modified", modified->as_header());
                    return response;
                  });
}

http::Response Application::get_collection(const http::Request &request, std::uint64_t user_id,
                                           const std::string &collection) {
  auto params = parse_get_params(request, user_id, collection);
  if (!params.has_value()) {
    return error_response(params.error());
  }
  auto precondition = parse_precondition(request);
  if (!precondition.has_value()) {
    return error_response(precondition.error());
  }

  return transact(request, user_id, collection, std::nullopt, false, *precondition,
                  [&](DbSession &session) -> std::expected<http::Response, ApiError> {
                    std::optional<std::string> next_offset;
                    std::vector<nlohmann::json> items;

                    if (params->full) {
                      auto page = session.get_bsos(*params);
                      if (!page.has_value()) {
                        if (page.error().is_collection_not_found()) {
                          page = PaginatedBsos{};
                        } else {
                          return db_error(page.error());
                        }
                      }
                      next_offset = page->offset;
                      for (const auto &bso : page->items) {
                        items.push_back(bso_json(bso));
                      }
                    } else {
                      auto page = session.get_bso_ids(*params);
                      if (!page.has_value()) {
                        if (page.error().is_collection_not_found()) {
                          page = PaginatedIds{};
                        } else {
                          return db_error(page.error());
                        }
                      }
                      next_offset = page->offset;
                      for (const auto &id : page->items) {
                        items.push_back(id);
                      }
                    }

                    const bool newlines = accepts_newlines(request);

                    http::Response response;
                    if (newlines) {
                      std::string body;
                      for (const auto &item : items) {
                        std::string line = item.dump();
                        // Newline-delimited responses escape embedded newlines.
                        std::string escaped;
                        escaped.reserve(line.size());
                        for (const char c : line) {
                          if (c == '\n') {
                            escaped += "\\u000a";
                          } else {
                            escaped += c;
                          }
                        }
                        body += escaped;
                        body += '\n';
                      }
                      response = http::Response::text(200, std::move(body), "application/newlines");
                    } else {
                      response = http::Response::json(200, items);
                    }
                    response.set_header("X-Weave-Records", std::to_string(items.size()));
                    if (next_offset.has_value()) {
                      response.set_header("X-Weave-Next-Offset", *next_offset);
                    }
                    return response;
                  });
}

http::Response Application::post_collection(const http::Request &request, std::uint64_t user_id,
                                            const std::string &collection) {
  // Batch clients declare the size of the accumulated upload. Reject values
  // above the configured limits before reading the body.
  const std::array<std::pair<std::string_view, std::uint32_t>, 4> declared_limits{{
      {"x-weave-records", m_settings.limits.max_post_records},
      {"x-weave-bytes", m_settings.limits.max_post_bytes},
      {"x-weave-total-records", m_settings.limits.max_total_records},
      {"x-weave-total-bytes", m_settings.limits.max_total_bytes},
  }};
  for (const auto &[name, limit] : declared_limits) {
    const auto value = request.header(name);
    if (!value.has_value()) {
      continue;
    }
    std::uint64_t parsed = 0;
    const auto result = std::from_chars(value->data(), value->data() + value->size(), parsed);
    if (result.ec != std::errc{} || result.ptr != value->data() + value->size()) {
      return error_response(ApiError::validation("Invalid integer value in " + std::string(name)));
    }
    if (parsed > limit) {
      return error_response(ApiError::size_limit_exceeded("size-limit-exceeded"));
    }
  }

  std::optional<std::string> batch_id;
  bool commit = false;
  const auto batch_param = request.query_param("batch");
  const auto commit_param = request.query_param("commit");
  if (batch_param.has_value() || commit_param.has_value()) {
    if (!batch_param.has_value()) {
      return error_response(ApiError::validation("Commit with no batch specified"));
    }
    if (commit_param.has_value()) {
      if (to_lower(*commit_param) != "true") {
        return error_response(ApiError::validation("commit parameter must be \"true\" to apply batches"));
      }
      commit = true;
    }
    const std::string value = *batch_param;
    if (value.empty()) {
      return error_response(ApiError::validation("Invalid batch ID: \"\""));
    }
    if (to_lower(value) != "true") {
      if (!valid_batch_id(value)) {
        return error_response(ApiError::validation("Invalid batch ID: \"" + value + "\""));
      }
      batch_id = value;
    }
  }

  // A commit applies the accumulated batch; the request body carries no records.
  const bool is_commit = commit && batch_id.has_value();

  HandlersParsedBodies bodies;
  if (!is_commit) {
    auto parsed = parse_collection_bodies(request, m_settings.limits);
    if (!parsed.has_value()) {
      return error_response(parsed.error());
    }
    bodies = std::move(*parsed);
  }

  auto precondition = parse_precondition(request);
  if (!precondition.has_value()) {
    return error_response(precondition.error());
  }

  std::vector<std::string> success_ids;
  for (const auto &bso : bodies.valid) {
    success_ids.push_back(bso.id);
  }

  return transact(request, user_id, collection, std::nullopt, true, *precondition,
                  [&](DbSession &session) -> std::expected<http::Response, ApiError> {
                    // `?batch=true&commit=true` (no batch id) is an optimisation for a
                    // plain POST and falls through to the normal path below.
                    if (batch_param.has_value() && !(!batch_id.has_value() && commit)) {
                      return post_collection_batch(session, user_id, collection, bodies.valid, bodies.invalid,
                                                   batch_id, commit);
                    }

                    auto modified = session.post_bsos(user_id, collection, bodies.valid);
                    if (!modified.has_value()) {
                      return db_error(modified.error());
                    }
                    nlohmann::json response_body{
                        {"modified", timestamp_json(*modified)},
                        {"success", success_ids},
                        {"failed", bodies.invalid},
                    };
                    auto response = http::Response::json(200, response_body);
                    response.set_header("X-Last-Modified", modified->as_header());
                    return response;
                  });
}

std::expected<http::Response, ApiError>
Application::post_collection_batch(DbSession &session, std::uint64_t user_id, const std::string &collection,
                                   const std::vector<PostBso> &valid, std::map<std::string, std::string> failed,
                                   const std::optional<std::string> &batch_id, bool commit) {
  std::vector<std::string> ids;
  ids.reserve(valid.size());
  for (const auto &bso : valid) {
    ids.push_back(bso.id);
  }

  CreateBatchResult batch;
  if (batch_id.has_value()) {
    auto is_valid = session.validate_batch(user_id, collection, *batch_id);
    if (!is_valid.has_value()) {
      return db_error(is_valid.error());
    }
    if (!*is_valid) {
      return db_error(DbError::batch_not_found());
    }
    std::optional<std::size_t> size;
    if (m_settings.enable_quota) {
      auto usage = session.get_quota_usage(user_id);
      if (!usage.has_value()) {
        return db_error(usage.error());
      }
      size = static_cast<std::size_t>(usage->total_bytes);
    }
    batch = CreateBatchResult{.id = *batch_id, .size = size};
  } else {
    auto created = session.create_batch(user_id, collection, {});
    if (!created.has_value()) {
      return db_error(created.error());
    }
    batch = *created;
  }

  std::vector<std::string> success;
  if (!commit) {
    if (!valid.empty()) {
      auto appended = session.append_to_batch(user_id, collection, batch, valid);
      if (!appended.has_value()) {
        if (appended.error().is_conflict() || appended.error().is_quota()) {
          return db_error(appended.error());
        }
        for (const auto &id : ids) {
          failed.emplace(id, "db error");
        }
      } else {
        success = ids;
      }
    }
    nlohmann::json body{
        {"success", success},
        {"failed", failed},
        {"batch", batch.id},
    };
    return http::Response::json(202, body);
  }

  auto existing = session.get_batch(user_id, collection, batch.id);
  if (!existing.has_value()) {
    return db_error(existing.error());
  }
  if (!existing->has_value()) {
    return db_error(DbError::batch_not_found());
  }

  auto modified = session.commit_batch(user_id, collection, batch.id);
  if (!modified.has_value()) {
    return db_error(modified.error());
  }

  nlohmann::json body{
      {"success", success},
      {"failed", failed},
      {"modified", timestamp_json(*modified)},
  };
  auto response = http::Response::json(200, body);
  response.set_header("X-Last-Modified", modified->as_header());
  return response;
}

http::Response Application::delete_collection(const http::Request &request, std::uint64_t user_id,
                                              const std::string &collection) {
  auto ids = parse_ids(request);
  if (!ids.has_value()) {
    return error_response(ids.error());
  }
  const auto id_list = *ids;

  const bool confirmed = request.header("x-confirm-delete").has_value() && *request.header("x-confirm-delete") == "1";
  const bool ignore_delete =
      m_settings.require_collection_delete_confirmation && id_list.empty() && collection != "tabs" && !confirmed;

  auto precondition = parse_precondition(request);
  if (!precondition.has_value()) {
    return error_response(precondition.error());
  }

  return transact(
      request, user_id, collection, std::nullopt, !ignore_delete, *precondition,
      [&](DbSession &session) -> std::expected<http::Response, ApiError> {
        if (ignore_delete) {
          auto timestamp = session.get_storage_timestamp(user_id);
          if (!timestamp.has_value()) {
            return db_error(timestamp.error());
          }
          return http::Response::json(200, timestamp_json(*timestamp));
        }

        const bool delete_bsos = !id_list.empty();
        std::expected<SyncTimestamp, DbError> result = delete_bsos ? session.delete_bsos(user_id, collection, id_list)
                                                                   : session.delete_collection(user_id, collection);

        if (!result.has_value() && (result.error().is_collection_not_found() || result.error().is_bso_not_found())) {
          result = session.get_storage_timestamp(user_id);
        }
        if (!result.has_value()) {
          return db_error(result.error());
        }

        auto response = http::Response::json(200, timestamp_json(*result));
        response.set_header("X-Last-Modified", result->as_header());
        return response;
      });
}

http::Response Application::get_bso(const http::Request &request, std::uint64_t user_id, const std::string &collection,
                                    const std::string &bso) {
  auto precondition = parse_precondition(request);
  if (!precondition.has_value()) {
    return error_response(precondition.error());
  }
  return transact(request, user_id, collection, bso, false, *precondition,
                  [&](DbSession &session) -> std::expected<http::Response, ApiError> {
                    auto result = session.get_bso(user_id, collection, bso);
                    if (!result.has_value()) {
                      return db_error(result.error());
                    }
                    if (!result->has_value()) {
                      return http::Response::empty(404);
                    }
                    return http::Response::json(200, bso_json(**result));
                  });
}

http::Response Application::put_bso(const http::Request &request, std::uint64_t user_id, const std::string &collection,
                                    const std::string &bso) {
  auto body = parse_single_bso(request, m_settings.limits);
  if (!body.has_value()) {
    return error_response(body.error());
  }
  if (!body->id.empty() && body->id != bso) {
    return error_response(ApiError::validation("conflicts with payload"));
  }
  if (body->collection.has_value() && *body->collection != collection) {
    return error_response(ApiError::validation("conflicts with payload"));
  }
  auto precondition = parse_precondition(request);
  if (!precondition.has_value()) {
    return error_response(precondition.error());
  }

  return transact(request, user_id, collection, bso, true, *precondition,
                  [&](DbSession &session) -> std::expected<http::Response, ApiError> {
                    auto modified = session.put_bso(PutBsoParams{
                        .user_id = user_id,
                        .collection = collection,
                        .id = bso,
                        .sortindex = body->sortindex,
                        .payload = body->payload,
                        .payload_size = std::nullopt,
                        .ttl = body->ttl,
                    });
                    if (!modified.has_value()) {
                      return db_error(modified.error());
                    }
                    auto response = http::Response::json(200, timestamp_json(*modified));
                    response.set_header("X-Last-Modified", modified->as_header());
                    return response;
                  });
}

http::Response Application::delete_bso(const http::Request &request, std::uint64_t user_id,
                                       const std::string &collection, const std::string &bso) {
  auto precondition = parse_precondition(request);
  if (!precondition.has_value()) {
    return error_response(precondition.error());
  }
  return transact(request, user_id, collection, bso, true, *precondition,
                  [&](DbSession &session) -> std::expected<http::Response, ApiError> {
                    auto modified = session.delete_bso(user_id, collection, bso);
                    if (!modified.has_value()) {
                      return db_error(modified.error());
                    }
                    auto response = http::Response::json(200, nlohmann::json{{"modified", timestamp_json(*modified)}});
                    response.set_header("X-Last-Modified", modified->as_header());
                    return response;
                  });
}

} // namespace ffsync
