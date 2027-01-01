// SPDX-License-Identifier: MPL-2.0
//
// A small set of transport-neutral HTTP request/response helpers. The
// application itself is a FastCGI responder; these types are what the CGI
// adapter and the handlers share.

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

namespace ffsync::http {

enum class Method { Get, Post, Put, Delete, Other };

[[nodiscard]] Method method_from_string(std::string_view text);
[[nodiscard]] std::string_view status_reason(int status);
// Validation for CGI/FastCGI supplied server identity values.
[[nodiscard]] bool is_valid_server_scheme(std::string_view scheme);
[[nodiscard]] bool is_valid_server_name(std::string_view name);

// Split a Host header value into the host name (brackets are kept for IPv6
// literals) and the port, defaulting to 443/80 based on the scheme. Returns
// std::nullopt for a malformed value.
[[nodiscard]] std::optional<std::uint16_t> port_from_host(std::string_view host, std::string_view scheme);
[[nodiscard]] std::string host_without_port(std::string_view host);

struct Request {
  Method method = Method::Other;
  std::string method_text;
  // Raw (still percent-encoded) path component of the target.
  std::string path;
  // Raw query component, without the leading '?'.
  std::string query;
  // Client address as reported by the FastCGI REMOTE_ADDR parameter.
  std::string remote_addr;
  // Request scheme from REQUEST_SCHEME or HTTPS.
  std::string scheme = "http";
  // Server identity from the FastCGI SERVER_NAME parameter.
  std::string server_name;
  // Server port from the FastCGI SERVER_PORT parameter. Zero means unknown.
  std::uint16_t server_port = 0;
  std::vector<std::pair<std::string, std::string>> headers;
  std::string body;

  [[nodiscard]] std::optional<std::string> header(std::string_view name) const;
  [[nodiscard]] std::optional<std::string> query_param(std::string_view name) const;
  // Public origin derived from FastCGI SERVER_NAME/SERVER_PORT and the
  // request scheme. Invalid values are replaced with safe defaults.
  [[nodiscard]] std::string base_url() const;
};

struct Response {
  int status = 200;
  std::vector<std::pair<std::string, std::string>> headers;
  std::string body;

  [[nodiscard]] static Response json(int status, const nlohmann::json &value);
  [[nodiscard]] static Response text(int status, std::string body, std::string_view content_type = "text/plain");
  [[nodiscard]] static Response empty(int status);

  Response &set_header(std::string name, std::string value);
  [[nodiscard]] bool has_header(std::string_view name) const;
};

// Percent-decoding used for path segments and query parameters. Returns
// std::nullopt for malformed escapes. `plus_as_space` should be true for query
// strings and false for path segments.
[[nodiscard]] std::optional<std::string> url_decode(std::string_view text, bool plus_as_space = false);

// Splits a path into non-empty segments without decoding them.
[[nodiscard]] std::vector<std::string> split_path(std::string_view path);

} // namespace ffsync::http
