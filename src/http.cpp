// SPDX-License-Identifier: MPL-2.0

#include "http.hpp"

#include <algorithm>
#include <cctype>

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
  for (const auto &[header_name, value] : headers) {
    if (header_name == lowered) {
      return value;
    }
  }
  return std::nullopt;
}

std::string Request::base_url() const {
  const auto first_value = [](std::string_view value) {
    const auto comma = value.find(',');
    std::string_view first = comma == std::string_view::npos ? value : value.substr(0, comma);
    while (!first.empty() && (first.front() == ' ' || first.front() == '\t')) {
      first.remove_prefix(1);
    }
    while (!first.empty() && (first.back() == ' ' || first.back() == '\t')) {
      first.remove_suffix(1);
    }
    return std::string(first);
  };
  const auto forwarded = [&](std::string_view name) -> std::optional<std::string> {
    const auto value = header(name);
    if (!value.has_value()) {
      return std::nullopt;
    }
    std::string first = first_value(*value);
    if (first.empty()) {
      return std::nullopt;
    }
    return first;
  };
  const std::string proto = forwarded("x-forwarded-proto").value_or(scheme.empty() ? "http" : scheme);
  const std::string host = forwarded("x-forwarded-host").value_or(forwarded("host").value_or("localhost"));
  return proto + "://" + host;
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
