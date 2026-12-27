// SPDX-License-Identifier: MPL-2.0
//
// Request routing and protocol handlers for Sync 1.5 storage.

#pragma once

#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "ffsync/auth.hpp"
#include "ffsync/errors.hpp"
#include "ffsync/fxa.hpp"
#include "ffsync/http.hpp"
#include "ffsync/settings.hpp"
#include "ffsync/storage_db.hpp"

namespace ffsync {

class Application {
  public:
    Application(Settings settings, std::shared_ptr<StorageDb> storage,
                std::shared_ptr<Authenticator> authenticator,
                std::shared_ptr<FxaService> fxa);
    ~Application();

    Application(const Application&) = delete;
    Application& operator=(const Application&) = delete;

    [[nodiscard]] http::Response handle(const http::Request& request);

  private:
    struct Precondition {
        enum class Kind { None, IfModifiedSince, IfUnmodifiedSince };
        Kind kind = Kind::None;
        SyncTimestamp timestamp;
    };

    using TransactionAction =
        std::function<std::expected<http::Response, ApiError>(DbSession&)>;

    [[nodiscard]] http::Response handle_storage(const http::Request& request,
                                                const std::vector<std::string>& segments);
    [[nodiscard]] http::Response handle_heartbeat();
    [[nodiscard]] http::Response handle_lbheartbeat();
    [[nodiscard]] http::Response handle_version();

    [[nodiscard]] std::expected<UserIdentity, ApiError> authenticate(
        const http::Request& request) const;
    [[nodiscard]] static bool path_identifies_user(
        std::string_view segment, const UserIdentity& identity);
    [[nodiscard]] std::expected<Precondition, ApiError> parse_precondition(
        const http::Request& request) const;

    [[nodiscard]] http::Response transact(const http::Request& request,
                                          std::uint64_t user_id,
                                          std::optional<std::string> collection,
                                          std::optional<std::string> bso, bool for_write,
                                          const Precondition& precondition,
                                          const TransactionAction& action);

    // Storage endpoints.
    [[nodiscard]] http::Response get_collections(const http::Request& request,
                                                 std::uint64_t user_id);
    [[nodiscard]] http::Response get_collection_counts(const http::Request& request,
                                                       std::uint64_t user_id);
    [[nodiscard]] http::Response get_collection_usage(const http::Request& request,
                                                      std::uint64_t user_id);
    [[nodiscard]] http::Response get_quota(const http::Request& request,
                                           std::uint64_t user_id);
    [[nodiscard]] http::Response get_configuration(const http::Request& request,
                                                   std::uint64_t user_id);
    [[nodiscard]] http::Response delete_all(const http::Request& request,
                                            std::uint64_t user_id);
    [[nodiscard]] http::Response get_collection(const http::Request& request,
                                                std::uint64_t user_id,
                                                const std::string& collection);
    [[nodiscard]] http::Response post_collection(const http::Request& request,
                                                 std::uint64_t user_id,
                                                 const std::string& collection);
    [[nodiscard]] http::Response delete_collection(const http::Request& request,
                                                   std::uint64_t user_id,
                                                   const std::string& collection);
    [[nodiscard]] http::Response get_bso(const http::Request& request,
                                         std::uint64_t user_id,
                                         const std::string& collection,
                                         const std::string& bso);
    [[nodiscard]] http::Response put_bso(const http::Request& request,
                                         std::uint64_t user_id,
                                         const std::string& collection,
                                         const std::string& bso);
    [[nodiscard]] http::Response delete_bso(const http::Request& request,
                                            std::uint64_t user_id,
                                            const std::string& collection,
                                            const std::string& bso);

    [[nodiscard]] std::expected<http::Response, ApiError> post_collection_batch(
        DbSession& session, std::uint64_t user_id, const std::string& collection,
        const std::vector<PostBso>& valid, std::map<std::string, std::string> failed,
        const std::optional<std::string>& batch_id, bool commit);

    Settings settings_;
    std::shared_ptr<StorageDb> storage_;
    std::shared_ptr<Authenticator> authenticator_;
    std::shared_ptr<FxaService> fxa_;
};

}  // namespace ffsync
