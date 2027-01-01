// SPDX-License-Identifier: MPL-2.0

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <map>
#include <string>
#include <thread>

#include "fastcgi.hpp"
#include "test_harness.hpp"

using namespace ffsync;

static std::uint8_t byte_at(std::string_view data, std::size_t position) {
  return static_cast<std::uint8_t>(static_cast<unsigned char>(data[position]));
}

static bool send_all(int fd, std::string_view data) {
  std::size_t sent = 0;
  while (sent < data.size()) {
    const ssize_t written = ::send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
    if (written <= 0) {
      return false;
    }
    sent += static_cast<std::size_t>(written);
  }
  return true;
}

static std::string read_all(int fd) {
  std::string data;
  char buffer[4096];
  while (true) {
    const ssize_t received = ::recv(fd, buffer, sizeof(buffer), 0);
    if (received <= 0) {
      break;
    }
    data.append(buffer, static_cast<std::size_t>(received));
  }
  return data;
}

static bool read_exact(int fd, void *data, std::size_t length) {
  auto *position = static_cast<char *>(data);
  std::size_t done = 0;
  while (done < length) {
    const ssize_t received = ::recv(fd, position + done, length - done, 0);
    if (received <= 0) {
      return false;
    }
    done += static_cast<std::size_t>(received);
  }
  return true;
}

// Read exactly one CGI response (through FCGI_END_REQUEST), leaving the
// connection open for a subsequent keep-alive request.
static std::string read_response(int fd) {
  std::string content;
  while (true) {
    unsigned char header[8]{};
    if (!read_exact(fd, header, sizeof(header))) {
      return {};
    }
    const auto type = header[1];
    const std::size_t length = (static_cast<std::size_t>(header[4]) << 8U) | header[5];
    const std::size_t padding = header[6];
    std::string body(length, '\0');
    if (length != 0 && !read_exact(fd, body.data(), length)) {
      return {};
    }
    unsigned char padding_bytes[255]{};
    if (padding != 0 && !read_exact(fd, padding_bytes, padding)) {
      return {};
    }
    if (type == static_cast<std::uint8_t>(fastcgi::RecordType::Stdout)) {
      content += body;
    }
    if (type == static_cast<std::uint8_t>(fastcgi::RecordType::EndRequest)) {
      break;
    }
  }
  return content;
}

static std::string request_stream(std::string_view path, bool keep_connection, std::string_view body = {}) {
  std::string stream;
  std::string begin(8, '\0');
  begin[0] = 0;
  begin[1] = 1; // FCGI_RESPONDER
  begin[2] = keep_connection ? 1 : 0;
  stream += fastcgi::encode_record(fastcgi::RecordType::BeginRequest, 1, begin);

  const std::map<std::string, std::string, std::less<>> params{
      {"REQUEST_METHOD", "GET"},
      {"REQUEST_URI", std::string(path)},
      {"HTTP_HOST", "localhost:8000"},
      {"SERVER_PORT", "8000"},
      {"CONTENT_LENGTH", std::to_string(body.size())},
  };
  stream += fastcgi::encode_record(fastcgi::RecordType::Params, 1, fastcgi::encode_nv_pairs(params));
  stream += fastcgi::encode_record(fastcgi::RecordType::Params, 1, "");
  if (!body.empty()) {
    stream += fastcgi::encode_record(fastcgi::RecordType::Stdin, 1, body);
  }
  stream += fastcgi::encode_record(fastcgi::RecordType::Stdin, 1, "");
  return stream;
}

struct ServerGuard {
  fastcgi::Server &server;
  std::thread &thread;
  ~ServerGuard() {
    server.shutdown();
    if (thread.joinable()) {
      thread.join();
    }
  }
};

// Extract the concatenated STDOUT content from a FastCGI record stream.
static std::string stdout_content(std::string_view records) {
  std::string content;
  std::size_t position = 0;
  while (position + 8 <= records.size()) {
    const auto type = byte_at(records, position + 1);
    const std::size_t length =
        (static_cast<std::size_t>(byte_at(records, position + 4)) << 8U) | byte_at(records, position + 5);
    const std::size_t padding = byte_at(records, position + 6);
    position += 8;
    if (position + length > records.size()) {
      break;
    }
    if (type == static_cast<std::uint8_t>(fastcgi::RecordType::Stdout)) {
      content.append(records.substr(position, length));
    }
    position += length + padding;
    if (type == static_cast<std::uint8_t>(fastcgi::RecordType::EndRequest)) {
      break;
    }
  }
  return content;
}

SYNC_TEST(fastcgi, nv_pairs_roundtrip) {
  const std::map<std::string, std::string, std::less<>> pairs{
      {"REQUEST_METHOD", "GET"},
      {"REQUEST_URI", "/1.5/1/storage/bookmarks?full=1"},
      {"HTTP_HOST", "localhost:8000"},
      {"EMPTY", ""},
  };
  const std::string encoded = fastcgi::encode_nv_pairs(pairs);
  auto decoded = fastcgi::decode_nv_pairs(encoded);
  CHECK(decoded.has_value());
  CHECK_EQ(decoded->size(), pairs.size());
  CHECK_EQ(decoded->at("REQUEST_METHOD"), "GET");
  CHECK_EQ(decoded->at("REQUEST_URI"), "/1.5/1/storage/bookmarks?full=1");
  CHECK_EQ(decoded->at("EMPTY"), "");
}

SYNC_TEST(fastcgi, nv_pairs_long_values) {
  const std::string long_value(300, 'x');
  const std::map<std::string, std::string, std::less<>> pairs{
      {"LONG", long_value},
  };
  const std::string encoded = fastcgi::encode_nv_pairs(pairs);
  auto decoded = fastcgi::decode_nv_pairs(encoded);
  CHECK(decoded.has_value());
  CHECK_EQ(decoded->at("LONG"), long_value);
}

SYNC_TEST(fastcgi, nv_pairs_reject_truncation) {
  const std::string encoded = fastcgi::encode_nv_pairs({{"A", "value"}});
  CHECK(!fastcgi::decode_nv_pairs(encoded.substr(0, encoded.size() - 1)).has_value());
  CHECK(!fastcgi::decode_nv_pairs(std::string("\x05", 1)).has_value());
}

SYNC_TEST(fastcgi, to_http_request_maps_cgi_parameters) {
  fastcgi::CgiRequest cgi;
  cgi.params = {
      {"REQUEST_METHOD", "POST"},
      {"REQUEST_URI", "/1.5/1/storage/bookmarks?batch=true"},
      {"HTTP_HOST", "localhost:8000"},
      {"HTTP_X_FOO", "bar"},
      {"CONTENT_TYPE", "application/json"},
      {"CONTENT_LENGTH", "2"},
      {"SERVER_PORT", "8000"},
      {"REMOTE_ADDR", "127.0.0.1"},
  };
  cgi.body = "{}";

  const http::Request request = fastcgi::to_http_request(cgi);
  CHECK(request.method == http::Method::Post);
  CHECK_EQ(request.method_text, "POST");
  CHECK_EQ(request.path, "/1.5/1/storage/bookmarks");
  CHECK_EQ(request.query, "batch=true");
  CHECK_EQ(request.remote_addr, "127.0.0.1");
  CHECK_EQ(*request.header("host"), "localhost:8000");
  CHECK_EQ(*request.header("x-foo"), "bar");
  CHECK_EQ(*request.header("content-type"), "application/json");
  CHECK_EQ(request.body, "{}");
}

SYNC_TEST(fastcgi, to_http_request_synthesises_host) {
  fastcgi::CgiRequest cgi;
  cgi.params = {
      {"REQUEST_METHOD", "GET"}, {"SCRIPT_NAME", "/index"}, {"SERVER_NAME", "sync.example.com"},
      {"SERVER_PORT", "443"},    {"HTTPS", "on"},
  };
  const http::Request request = fastcgi::to_http_request(cgi);
  CHECK_EQ(request.path, "/index");
  CHECK_EQ(*request.header("host"), "sync.example.com");
  CHECK_EQ(request.server_name, "sync.example.com");
  CHECK_EQ(request.server_port, std::uint16_t{443});
  CHECK_EQ(request.base_url(), "https://sync.example.com");
}

SYNC_TEST(fastcgi, to_http_request_synthesises_non_default_port_for_scheme) {
  fastcgi::CgiRequest cgi;
  cgi.params = {
      {"REQUEST_METHOD", "GET"},
      {"SERVER_NAME", "sync.example.com"},
      {"SERVER_PORT", "443"},
      {"REQUEST_SCHEME", "http"},
  };
  const http::Request request = fastcgi::to_http_request(cgi);
  CHECK_EQ(*request.header("host"), "sync.example.com:443");
  CHECK_EQ(request.base_url(), "http://sync.example.com:443");
}

SYNC_TEST(fastcgi, cgi_response_encoding) {
  auto response = http::Response::json(200, nlohmann::json{{"ok", true}});
  response.set_header("X-Test", "yes");
  response.set_header("Connection", "keep-alive");
  const std::string encoded = fastcgi::encode_cgi_response(response);

  CHECK(encoded.starts_with("Status: 200 OK\r\n"));
  CHECK(encoded.find("Content-Type: application/json\r\n") != std::string::npos);
  CHECK(encoded.find("X-Test: yes\r\n") != std::string::npos);
  CHECK(encoded.find("Connection:") == std::string::npos);
  CHECK(encoded.find("\r\n\r\n{\"ok\":true}") != std::string::npos);
}

SYNC_TEST(fastcgi, server_roundtrip_over_unix_socket) {
  const auto socket_path =
      (std::filesystem::temp_directory_path() / ("ffsync-fastcgi-test-" + std::to_string(::getpid()) + ".sock"))
          .string();

  fastcgi::ServerOptions options;
  options.socket_path = socket_path;
  options.worker_threads = 1;

  fastcgi::Server server(options, [](const http::Request &request) {
    return http::Response::json(200, nlohmann::json{{"method", request.method_text},
                                                    {"path", request.path},
                                                    {"query", request.query},
                                                    {"body", request.body}});
  });
  CHECK(server.bind().has_value());

  std::thread thread([&] { server.serve(); });
  ServerGuard guard{server, thread};

  const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  CHECK(fd >= 0);
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  CHECK(socket_path.size() < sizeof(address.sun_path));
  std::memcpy(address.sun_path, socket_path.c_str(), socket_path.size() + 1);
  CHECK(::connect(fd, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) == 0);

  std::string stream;
  std::string begin(8, '\0');
  begin[0] = 0;
  begin[1] = 1; // FCGI_RESPONDER, big endian
  begin[2] = 0; // no keep-connection
  stream += fastcgi::encode_record(fastcgi::RecordType::BeginRequest, 1, begin);

  const std::map<std::string, std::string, std::less<>> params{
      {"REQUEST_METHOD", "GET"}, {"REQUEST_URI", "/hello?x=1"}, {"HTTP_HOST", "localhost:8000"},
      {"SERVER_PORT", "8000"},   {"CONTENT_LENGTH", "0"},
  };
  stream += fastcgi::encode_record(fastcgi::RecordType::Params, 1, fastcgi::encode_nv_pairs(params));
  stream += fastcgi::encode_record(fastcgi::RecordType::Params, 1, "");
  stream += fastcgi::encode_record(fastcgi::RecordType::Stdin, 1, "");
  CHECK(send_all(fd, stream));
  ::shutdown(fd, SHUT_WR);

  const std::string records = read_all(fd);
  ::close(fd);

  const std::string cgi = stdout_content(records);
  CHECK(cgi.starts_with("Status: 200 OK\r\n"));
  CHECK(cgi.find("\"method\":\"GET\"") != std::string::npos);
  CHECK(cgi.find("\"path\":\"/hello\"") != std::string::npos);
  CHECK(cgi.find("\"query\":\"x=1\"") != std::string::npos);
}

SYNC_TEST(fastcgi, server_keep_alive_handles_multiple_requests) {
  const auto socket_path =
      (std::filesystem::temp_directory_path() / ("ffsync-fastcgi-keepalive-" + std::to_string(::getpid()) + ".sock"))
          .string();

  fastcgi::ServerOptions options;
  options.socket_path = socket_path;
  options.worker_threads = 1;

  fastcgi::Server server(options, [](const http::Request &request) {
    return http::Response::json(200, nlohmann::json{{"path", request.path}});
  });
  CHECK(server.bind().has_value());
  std::thread thread([&] { server.serve(); });
  ServerGuard guard{server, thread};

  const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  CHECK(fd >= 0);
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  CHECK(socket_path.size() < sizeof(address.sun_path));
  std::memcpy(address.sun_path, socket_path.c_str(), socket_path.size() + 1);
  CHECK(::connect(fd, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) == 0);

  CHECK(send_all(fd, request_stream("/first", true)));
  const std::string first = read_response(fd);
  CHECK(first.find("\"path\":\"/first\"") != std::string::npos);

  CHECK(send_all(fd, request_stream("/second", false)));
  const std::string second = read_response(fd);
  CHECK(second.find("\"path\":\"/second\"") != std::string::npos);
  ::close(fd);
}

SYNC_TEST(fastcgi, unknown_role_is_reported) {
  const auto socket_path = (std::filesystem::temp_directory_path() /
                            ("ffsync-fastcgi-role-" + std::to_string(::getpid()) + ".sock"))
                               .string();

  fastcgi::ServerOptions options;
  options.socket_path = socket_path;
  options.worker_threads = 1;

  fastcgi::Server server(options, [](const http::Request &) {
    return http::Response::json(200, nlohmann::json::object());
  });
  CHECK(server.bind().has_value());
  std::thread thread([&] { server.serve(); });
  ServerGuard guard{server, thread};

  const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  CHECK(fd >= 0);
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  CHECK(socket_path.size() < sizeof(address.sun_path));
  std::memcpy(address.sun_path, socket_path.c_str(), socket_path.size() + 1);
  CHECK(::connect(fd, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) == 0);

  std::string begin(8, '\0');
  begin[0] = 0;
  begin[1] = 2; // FCGI_AUTHORIZER, not FCGI_RESPONDER
  CHECK(send_all(fd, fastcgi::encode_record(fastcgi::RecordType::BeginRequest, 1, begin)));
  ::shutdown(fd, SHUT_WR);
  const std::string records = read_all(fd);
  ::close(fd);

  // Locate END_REQUEST and check protocolStatus == FCGI_UNKNOWN_ROLE (3).
  std::size_t position = 0;
  bool found = false;
  while (position + 8 <= records.size()) {
    const auto type = byte_at(records, position + 1);
    const std::size_t length =
        (static_cast<std::size_t>(byte_at(records, position + 4)) << 8U) | byte_at(records, position + 5);
    const std::size_t padding = byte_at(records, position + 6);
    position += 8;
    if (position + length > records.size()) {
      break;
    }
    if (type == static_cast<std::uint8_t>(fastcgi::RecordType::EndRequest)) {
      found = true;
      CHECK_EQ(byte_at(records, position + 4), std::uint8_t{3});
      break;
    }
    position += length + padding;
  }
  CHECK(found);
}

SYNC_TEST(fastcgi, server_rejects_oversized_body) {
  const auto socket_path =
      (std::filesystem::temp_directory_path() / ("ffsync-fastcgi-large-" + std::to_string(::getpid()) + ".sock"))
          .string();

  fastcgi::ServerOptions options;
  options.socket_path = socket_path;
  options.worker_threads = 1;
  options.max_request_bytes = 8;

  fastcgi::Server server(options,
                         [](const http::Request &) { return http::Response::json(200, nlohmann::json::object()); });
  CHECK(server.bind().has_value());
  std::thread thread([&] { server.serve(); });
  ServerGuard guard{server, thread};

  const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  CHECK(fd >= 0);
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  CHECK(socket_path.size() < sizeof(address.sun_path));
  std::memcpy(address.sun_path, socket_path.c_str(), socket_path.size() + 1);
  CHECK(::connect(fd, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) == 0);

  CHECK(send_all(fd, request_stream("/large", false, std::string(64, 'x'))));
  const std::string response = read_response(fd);
  CHECK(response.starts_with("Status: 413"));
  CHECK(response.find("17") != std::string::npos);
  ::close(fd);
}
