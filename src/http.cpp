// SPDX-License-Identifier: MPL-2.0

#include "http.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>

namespace ffsync::http {

static std::string to_lower(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string_view status_reason(int status) {
  switch (status) {
  case 200:
    return "OK";
  case 201:
    return "Created";
  case 202:
    return "Accepted";
  case 204:
    return "No Content";
  case 304:
    return "Not Modified";
  case 400:
    return "Bad Request";
  case 401:
    return "Unauthorized";
  case 403:
    return "Forbidden";
  case 404:
    return "Not Found";
  case 405:
    return "Method Not Allowed";
  case 406:
    return "Not Acceptable";
  case 409:
    return "Conflict";
  case 411:
    return "Length Required";
  case 412:
    return "Precondition Failed";
  case 413:
    return "Payload Too Large";
  case 415:
    return "Unsupported Media Type";
  case 429:
    return "Too Many Requests";
  case 431:
    return "Request Header Fields Too Large";
  case 500:
    return "Internal Server Error";
  case 503:
    return "Service Unavailable";
  case 505:
    return "HTTP Version Not Supported";
  default:
    return "Unknown";
  }
}

Method method_from_string(std::string_view text) {
  if (text == "GET") {
    return Method::Get;
  }
  if (text == "POST") {
    return Method::Post;
  }
  if (text == "PUT") {
    return Method::Put;
  }
  if (text == "DELETE") {
    return Method::Delete;
  }
  return Method::Other;
}

std::optional<std::string> Request::header(std::string_view name) const {
  const std::string lowered = to_lower(name);
  const std::string *found = nullptr;
  for (const auto &[header_name, value] : headers) {
    if (to_lower(header_name) != lowered) {
      continue;
    }
    if (found != nullptr && *found != value) {
      // Conflicting duplicate headers are ambiguous. Acting on an arbitrary
      // one (for example one of two Authorization values) is unsafe, so treat
      // the header as absent.
      return std::nullopt;
    }
    found = &value;
  }
  if (found == nullptr) {
    return std::nullopt;
  }
  return *found;
}

bool is_valid_server_scheme(std::string_view scheme) { return scheme == "http" || scheme == "https"; }

// Returns the position of the colon separating host and port, or npos when the
// value has no port. Handles bracketed IPv6 literals ("[::1]:8080").
static std::string_view::size_type port_separator(std::string_view host) {
  if (!host.empty() && host.front() == '[') {
    const auto close = host.find(']');
    if (close == std::string_view::npos) {
      return std::string_view::npos;
    }
    if (close + 1 < host.size() && host[close + 1] == ':') {
      return close + 1;
    }
    return std::string_view::npos;
  }
  return host.rfind(':');
}

std::optional<std::uint16_t> port_from_host(std::string_view host, std::string_view scheme) {
  if (host.empty()) {
    return std::nullopt;
  }
  if (host.front() == '[') {
    const auto close = host.find(']');
    if (close == std::string_view::npos) {
      return std::nullopt;
    }
    // Nothing may follow the closing bracket except ":port".
    if (close + 1 < host.size() && host[close + 1] != ':') {
      return std::nullopt;
    }
  }
  const auto colon = port_separator(host);
  if (colon == std::string_view::npos) {
    return scheme == "https" ? 443 : 80;
  }
  std::uint32_t port = 0;
  const auto text = host.substr(colon + 1);
  if (text.empty()) {
    return std::nullopt;
  }
  const auto result = std::from_chars(text.data(), text.data() + text.size(), port);
  if (result.ec != std::errc{} || result.ptr != text.data() + text.size() || port > 65535) {
    return std::nullopt;
  }
  return static_cast<std::uint16_t>(port);
}

std::string host_without_port(std::string_view host) {
  const auto colon = port_separator(host);
  return colon == std::string_view::npos ? std::string(host) : std::string(host.substr(0, colon));
}

bool is_valid_server_name(std::string_view name) {
  if (name.empty() || name.size() > 255) {
    return false;
  }
  // Hostnames, IPv4 literals and bracketed/plain IPv6 literals. Reject
  // separators and quoting characters that could break out of a URL or a
  // JSON string.
  return std::all_of(name.begin(), name.end(), [](unsigned char c) {
    return std::isalnum(c) != 0 || c == '.' || c == '-' || c == '_' || c == ':' || c == '[' || c == ']';
  });
}

std::string Request::base_url() const {
  const std::string proto = is_valid_server_scheme(scheme) ? scheme : "http";
  const std::string host = is_valid_server_name(server_name) ? server_name : "localhost";
  const bool default_port =
      server_port == 0 || (proto == "http" && server_port == 80) || (proto == "https" && server_port == 443);
  return proto + "://" + host + (default_port ? "" : ":" + std::to_string(server_port));
}

std::optional<std::string> Request::query_param(std::string_view name) const {
  std::size_t position = 0;
  while (position <= query.size()) {
    const auto end = query.find('&', position);
    const std::string_view pair = end == std::string::npos ? std::string_view(query).substr(position)
                                                           : std::string_view(query).substr(position, end - position);
    const auto equals = pair.find('=');
    const std::string_view raw_key = equals == std::string_view::npos ? pair : pair.substr(0, equals);
    const auto key = url_decode(raw_key, true);
    if (key.has_value() && *key == name) {
      if (equals == std::string_view::npos) {
        return std::string();
      }
      const auto value = url_decode(pair.substr(equals + 1), true);
      if (!value.has_value()) {
        return std::nullopt;
      }
      return *value;
    }
    if (end == std::string::npos) {
      break;
    }
    position = end + 1;
  }
  return std::nullopt;
}

Response Response::json(int status, const nlohmann::json &value) {
  Response response;
  response.status = status;
  response.body = value.dump();
  response.set_header("Content-Type", "application/json");
  return response;
}

Response Response::text(int status, std::string body, std::string_view content_type) {
  Response response;
  response.status = status;
  response.body = std::move(body);
  response.set_header("Content-Type", std::string(content_type));
  return response;
}

Response Response::empty(int status) {
  Response response;
  response.status = status;
  return response;
}

Response &Response::set_header(std::string name, std::string value) {
  for (auto &[existing_name, existing_value] : headers) {
    if (to_lower(existing_name) == to_lower(name)) {
      existing_value = std::move(value);
      return *this;
    }
  }
  headers.emplace_back(std::move(name), std::move(value));
  return *this;
}

bool Response::has_header(std::string_view name) const {
  const std::string lowered = to_lower(name);
  return std::any_of(headers.begin(), headers.end(),
                     [&](const auto &header) { return to_lower(header.first) == lowered; });
}

std::optional<std::string> url_decode(std::string_view text, bool plus_as_space) {
  std::string out;
  out.reserve(text.size());
  for (std::size_t i = 0; i < text.size(); ++i) {
    const char c = text[i];
    if (c == '%') {
      if (i + 2 >= text.size()) {
        return std::nullopt;
      }
      const auto hex_value = [](char digit) -> int {
        if (digit >= '0' && digit <= '9') {
          return digit - '0';
        }
        if (digit >= 'a' && digit <= 'f') {
          return digit - 'a' + 10;
        }
        if (digit >= 'A' && digit <= 'F') {
          return digit - 'A' + 10;
        }
        return -1;
      };
      const int high = hex_value(text[i + 1]);
      const int low = hex_value(text[i + 2]);
      if (high < 0 || low < 0) {
        return std::nullopt;
      }
      out.push_back(static_cast<char>((high << 4) | low));
      i += 2;
    } else if (c == '+' && plus_as_space) {
      out.push_back(' ');
    } else {
      out.push_back(c);
    }
  }
  return out;
}

std::vector<std::string> split_path(std::string_view path) {
  std::vector<std::string> segments;
  std::size_t position = 0;
  while (position < path.size()) {
    while (position < path.size() && path[position] == '/') {
      ++position;
    }
    if (position >= path.size()) {
      break;
    }
    const auto end = path.find('/', position);
    if (end == std::string_view::npos) {
      segments.emplace_back(path.substr(position));
      break;
    }
    segments.emplace_back(path.substr(position, end - position));
    position = end;
  }
  return segments;
}

} // namespace ffsync::http
