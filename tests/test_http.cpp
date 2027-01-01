// SPDX-License-Identifier: MPL-2.0

#include <string>

#include "http.hpp"
#include "test_harness.hpp"

using namespace ffsync;

SYNC_TEST(http, url_decode) {
  CHECK_EQ(*http::url_decode("a%20b"), "a b");
  CHECK_EQ(*http::url_decode("a+b", true), "a b");
  CHECK_EQ(*http::url_decode("a+b", false), "a+b");
  CHECK_EQ(*http::url_decode("%2F%2f"), "//");
  CHECK(!http::url_decode("%2").has_value());
  CHECK(!http::url_decode("%zz").has_value());
}

SYNC_TEST(http, split_path) {
  const auto segments = http::split_path("/1.5/1/storage/bookmarks");
  CHECK_EQ(segments.size(), std::size_t{4});
  CHECK_EQ(segments[0], "1.5");
  CHECK_EQ(segments[3], "bookmarks");
  CHECK(http::split_path("/").empty());
  CHECK_EQ(http::split_path("//a//b/").size(), std::size_t{2});
}

SYNC_TEST(http, method_parsing) {
  CHECK(http::method_from_string("GET") == http::Method::Get);
  CHECK(http::method_from_string("POST") == http::Method::Post);
  CHECK(http::method_from_string("PUT") == http::Method::Put);
  CHECK(http::method_from_string("DELETE") == http::Method::Delete);
  CHECK(http::method_from_string("PATCH") == http::Method::Other);
}

SYNC_TEST(http, request_helpers) {
  http::Request request;
  request.path = "/1.5/1/storage/c";
  request.query = "ids=a%2Cb&full&limit=5&q=hello+world";
  request.headers = {{"content-type", "application/json"}};

  CHECK_EQ(*request.header("Content-Type"), "application/json");
  CHECK(!request.header("authorization").has_value());
  CHECK_EQ(*request.query_param("ids"), "a,b");
  CHECK_EQ(*request.query_param("full"), "");
  CHECK_EQ(*request.query_param("limit"), "5");
  CHECK_EQ(*request.query_param("q"), "hello world");
  CHECK(!request.query_param("missing").has_value());
}

SYNC_TEST(http, response_headers_are_case_insensitive) {
  auto response = http::Response::json(200, nlohmann::json{{"ok", true}});
  CHECK(response.has_header("Content-Type"));
  response.set_header("content-type", "text/plain");
  CHECK_EQ(response.headers.size(), std::size_t{1});
  CHECK_EQ(response.headers.front().second, "text/plain");
}

SYNC_TEST(http, duplicate_headers_are_rejected_when_ambiguous) {
  http::Request request;
  request.headers = {{"authorization", "Basic one"}, {"authorization", "Basic two"}};
  CHECK(!request.header("authorization").has_value());

  request.headers = {{"x-repeat", "same"}, {"X-Repeat", "same"}};
  CHECK_EQ(*request.header("x-repeat"), "same");
}

SYNC_TEST(http, base_url_ignores_invalid_server_values) {
  http::Request request;
  request.scheme = "ftp";
  request.server_name = "example.com\" evil";
  request.server_port = 1234;
  CHECK_EQ(request.base_url(), "http://localhost:1234");

  request.scheme = "https";
  request.server_name = "sync.example.com";
  request.server_port = 443;
  CHECK_EQ(request.base_url(), "https://sync.example.com");
}

SYNC_TEST(http, host_header_parsing_handles_ipv6_and_ports) {
  CHECK_EQ(http::host_without_port("sync.example.com:8000"), "sync.example.com");
  CHECK_EQ(http::host_without_port("sync.example.com"), "sync.example.com");
  CHECK_EQ(http::host_without_port("[::1]:8000"), "[::1]");
  CHECK_EQ(http::host_without_port("[::1]"), "[::1]");

  CHECK_EQ(http::port_from_host("sync.example.com", "https"), std::optional<std::uint16_t>{443});
  CHECK_EQ(http::port_from_host("sync.example.com", "http"), std::optional<std::uint16_t>{80});
  CHECK_EQ(http::port_from_host("sync.example.com:8443", "https"), std::optional<std::uint16_t>{8443});
  CHECK_EQ(http::port_from_host("[::1]", "https"), std::optional<std::uint16_t>{443});
  CHECK_EQ(http::port_from_host("[::1]:8443", "https"), std::optional<std::uint16_t>{8443});
  CHECK(!http::port_from_host("sync.example.com:junk", "https").has_value());
  CHECK(!http::port_from_host("[::1", "https").has_value());
  CHECK(!http::port_from_host("[::1]x", "https").has_value());
}
