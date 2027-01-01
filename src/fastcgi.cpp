// SPDX-License-Identifier: MPL-2.0

#include "fastcgi.hpp"

#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstring>
#include <optional>
#include <stdexcept>
#include <thread>

#include "errors.hpp"

namespace ffsync::fastcgi {

static constexpr std::size_t kMaxRecordContent = 65535;
static constexpr std::size_t kRecordHeaderSize = 8;
static constexpr std::uint8_t kVersion = 1;
static constexpr std::uint16_t kResponderRole = 1;
static constexpr std::uint8_t kKeepConnectionFlag = 1;
static constexpr std::uint8_t kRequestComplete = 0;
static constexpr std::uint8_t kUnknownRole = 3;

static void wipe_bytes(std::string &text) {
  if (!text.empty()) {
    ::explicit_bzero(text.data(), text.size());
  }
  text.clear();
}

static std::string to_lower(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

struct FastcgiRecordHeader {
  std::uint8_t version = 0;
  RecordType type = RecordType::Unknown;
  std::uint16_t request_id = 0;
  std::uint16_t content_length = 0;
  std::uint8_t padding_length = 0;
};

static bool read_exact(int fd, void *data, std::size_t length) {
  auto *position = static_cast<char *>(data);
  std::size_t done = 0;
  while (done < length) {
    const ssize_t received = ::read(fd, position + done, length - done);
    if (received < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (received == 0) {
      return false;
    }
    done += static_cast<std::size_t>(received);
  }
  return true;
}

static bool write_all(int fd, std::string_view data) {
  std::size_t written = 0;
  while (written < data.size()) {
    const ssize_t sent = ::send(fd, data.data() + written, data.size() - written, MSG_NOSIGNAL);
    if (sent < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (sent == 0) {
      return false;
    }
    written += static_cast<std::size_t>(sent);
  }
  return true;
}

static std::optional<FastcgiRecordHeader> read_record_header(int fd) {
  std::array<unsigned char, kRecordHeaderSize> raw{};
  if (!read_exact(fd, raw.data(), raw.size())) {
    return std::nullopt;
  }
  FastcgiRecordHeader header;
  header.version = raw[0];
  header.type = static_cast<RecordType>(raw[1]);
  header.request_id = static_cast<std::uint16_t>((static_cast<std::uint16_t>(raw[2]) << 8U) | raw[3]);
  header.content_length = static_cast<std::uint16_t>((static_cast<std::uint16_t>(raw[4]) << 8U) | raw[5]);
  header.padding_length = raw[6];
  return header;
}

static bool skip_padding(int fd, std::uint8_t padding_length) {
  if (padding_length == 0) {
    return true;
  }
  std::array<char, 255> padding{};
  return read_exact(fd, padding.data(), padding_length);
}

static void send_records(int fd, std::uint16_t request_id, std::string_view payload) {
  std::size_t position = 0;
  while (position < payload.size()) {
    const std::size_t take = std::min(kMaxRecordContent, payload.size() - position);
    if (!write_all(fd, encode_record(RecordType::Stdout, request_id, payload.substr(position, take)))) {
      return;
    }
    position += take;
  }
  // Terminate the stdout stream.
  write_all(fd, encode_record(RecordType::Stdout, request_id, {}));
}

static void send_end_request(int fd, std::uint16_t request_id, std::uint8_t protocol_status = kRequestComplete) {
  std::string body(8, '\0');
  // applicationStatus = 0, protocolStatus = request complete / unknown role, reserved.
  body[4] = static_cast<char>(protocol_status);
  write_all(fd, encode_record(RecordType::EndRequest, request_id, body));
}

static http::Response simple_response(int status, int weave_code) { return http::Response::json(status, weave_code); }

static void set_socket_timeout(int fd, int seconds) {
  timeval timeout{};
  timeout.tv_sec = seconds;
  timeout.tv_usec = 0;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
  ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
}

std::string encode_nv_pairs(const std::map<std::string, std::string, std::less<>> &pairs) {
  std::string out;
  const auto append_length = [&out](std::size_t length) {
    if (length < 0x80U) {
      out.push_back(static_cast<char>(length));
    } else {
      const auto value = static_cast<std::uint32_t>(length);
      out.push_back(static_cast<char>(0x80U | ((value >> 24U) & 0x7FU)));
      out.push_back(static_cast<char>((value >> 16U) & 0xFFU));
      out.push_back(static_cast<char>((value >> 8U) & 0xFFU));
      out.push_back(static_cast<char>(value & 0xFFU));
    }
  };

  for (const auto &[name, value] : pairs) {
    append_length(name.size());
    append_length(value.size());
    out += name;
    out += value;
  }
  return out;
}

std::expected<std::map<std::string, std::string, std::less<>>, std::string> decode_nv_pairs(std::string_view data) {
  std::map<std::string, std::string, std::less<>> pairs;
  std::size_t position = 0;

  const auto read_length = [&](std::uint32_t &length) -> bool {
    if (position >= data.size()) {
      return false;
    }
    const auto first = static_cast<unsigned char>(data[position++]);
    if ((first & 0x80U) == 0) {
      length = first;
      return true;
    }
    if (position + 3 > data.size()) {
      return false;
    }
    length = ((static_cast<std::uint32_t>(first) & 0x7FU) << 24U) |
             (static_cast<std::uint32_t>(static_cast<unsigned char>(data[position])) << 16U) |
             (static_cast<std::uint32_t>(static_cast<unsigned char>(data[position + 1])) << 8U) |
             static_cast<std::uint32_t>(static_cast<unsigned char>(data[position + 2]));
    position += 3;
    return true;
  };

  while (position < data.size()) {
    std::uint32_t name_length = 0;
    std::uint32_t value_length = 0;
    if (!read_length(name_length) || !read_length(value_length)) {
      return std::unexpected("truncated name/value pair header");
    }
    if (position + name_length + value_length > data.size()) {
      return std::unexpected("truncated name/value pair");
    }
    std::string name(data.substr(position, name_length));
    position += name_length;
    std::string value(data.substr(position, value_length));
    position += value_length;
    pairs.insert_or_assign(std::move(name), std::move(value));
  }
  return pairs;
}

std::string encode_record(RecordType type, std::uint16_t request_id, std::string_view content) {
  std::string record;
  record.reserve(kRecordHeaderSize + content.size() + 7);
  record.push_back(static_cast<char>(kVersion));
  record.push_back(static_cast<char>(type));
  record.push_back(static_cast<char>((request_id >> 8U) & 0xFFU));
  record.push_back(static_cast<char>(request_id & 0xFFU));
  record.push_back(static_cast<char>((content.size() >> 8U) & 0xFFU));
  record.push_back(static_cast<char>(content.size() & 0xFFU));
  const auto padding = static_cast<std::uint8_t>((8U - (content.size() % 8U)) % 8U);
  record.push_back(static_cast<char>(padding));
  record.push_back('\0');
  record += content;
  record.append(padding, '\0');
  return record;
}

http::Request to_http_request(const CgiRequest &request) {
  const auto get = [&request](std::string_view name) -> std::optional<std::string> {
    const auto iterator = request.params.find(name);
    if (iterator == request.params.end()) {
      return std::nullopt;
    }
    return iterator->second;
  };

  http::Request result;
  result.body = request.body;
  result.remote_addr = get("REMOTE_ADDR").value_or("");
  if (const auto scheme = get("REQUEST_SCHEME"); scheme.has_value() && !scheme->empty()) {
    result.scheme = *scheme;
  } else if (const auto https = get("HTTPS"); https.has_value() && (*https == "on" || *https == "1")) {
    result.scheme = "https";
  }
  result.server_name = get("SERVER_NAME").value_or("localhost");
  if (!http::is_valid_server_name(result.server_name)) {
    result.server_name = "localhost";
  }
  if (!http::is_valid_server_scheme(result.scheme)) {
    result.scheme = "http";
  }
  if (const auto port = get("SERVER_PORT"); port.has_value()) {
    std::uint32_t value = 0;
    const auto parsed = std::from_chars(port->data(), port->data() + port->size(), value);
    if (parsed.ec == std::errc{} && parsed.ptr == port->data() + port->size() && value <= 65535) {
      result.server_port = static_cast<std::uint16_t>(value);
    }
  }

  const std::string method = get("REQUEST_METHOD").value_or("GET");
  result.method_text = method;
  result.method = http::method_from_string(method);

  std::string target = get("REQUEST_URI").value_or("");
  if (target.empty()) {
    target = get("SCRIPT_NAME").value_or("");
    target += get("PATH_INFO").value_or("");
  }
  if (target.empty()) {
    target = "/";
  }
  const auto question = target.find('?');
  if (question == std::string::npos) {
    result.path = target;
  } else {
    result.path = target.substr(0, question);
    result.query = target.substr(question + 1);
  }

  for (const auto &[name, value] : request.params) {
    if (name == "CONTENT_TYPE") {
      result.headers.emplace_back("content-type", value);
    } else if (name == "CONTENT_LENGTH") {
      result.headers.emplace_back("content-length", value);
    } else if (name.starts_with("HTTP_")) {
      std::string header = to_lower(std::string_view(name).substr(5));
      std::replace(header.begin(), header.end(), '_', '-');
      result.headers.emplace_back(std::move(header), value);
    }
  }

  if (result.header("host") == std::nullopt) {
    std::string host = result.server_name;
    const bool default_port = result.server_port == 0 ||
                              ((result.scheme == "https" && result.server_port == 443) ||
                               (result.scheme != "https" && result.server_port == 80));
    if (!default_port) {
      host += ":" + std::to_string(result.server_port);
    }
    result.headers.emplace_back("host", std::move(host));
  }
  return result;
}

std::string encode_cgi_response(const http::Response &response) {
  static constexpr std::array<std::string_view, 9> kHopByHop{
      "connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "proxy-connection", "date", "server",
  };

  std::string out =
      "Status: " + std::to_string(response.status) + " " + std::string(http::status_reason(response.status)) + "\r\n";

  bool has_content_type = false;
  for (const auto &[name, value] : response.headers) {
    const std::string lowered = to_lower(name);
    if (std::find(kHopByHop.begin(), kHopByHop.end(), lowered) != kHopByHop.end()) {
      continue;
    }
    if (lowered == "content-type") {
      has_content_type = true;
    }
    out += name;
    out += ": ";
    out += value;
    out += "\r\n";
  }
  if (!has_content_type) {
    out += "Content-Type: application/json\r\n";
  }
  out += "Content-Length: ";
  out += std::to_string(response.body.size());
  out += "\r\n\r\n";
  out += response.body;
  return out;
}

Server::Server(ServerOptions options, Handler handler) : m_options(std::move(options)), m_handler(std::move(handler)) {}

Server::~Server() { shutdown(); }

std::expected<void, std::string> Server::bind() {
  if (m_options.listen_fd >= 0) {
    m_listen_fd.store(m_options.listen_fd);
    m_owns_socket = false;
    return {};
  }

  if (m_options.socket_path.empty()) {
    return std::unexpected("fastcgi socket path is empty");
  }
  if (m_options.socket_path.size() >= sizeof(sockaddr_un::sun_path)) {
    return std::unexpected("fastcgi socket path is too long");
  }

  const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) {
    return std::unexpected(std::string("socket: ") + std::strerror(errno));
  }

  // Bind to a short temporary name in the same directory and rename() it into
  // place. The final path never exists with wider permissions, and there is no
  // window in which it is absent (which the old unlink()+bind() sequence left
  // open to local attackers).
  std::string bind_path = m_options.socket_path;
  bool use_temporary = false;
  {
    const auto slash = m_options.socket_path.rfind('/');
    const std::string directory =
        slash == std::string::npos ? std::string(".") : m_options.socket_path.substr(0, slash);
    const std::string suffix = "/.ffs." + std::to_string(static_cast<long>(::getpid()));
    if (directory.size() + suffix.size() < sizeof(sockaddr_un::sun_path)) {
      bind_path = directory + suffix;
      use_temporary = true;
      ::unlink(bind_path.c_str());
    }
  }
  if (!use_temporary) {
    ::unlink(bind_path.c_str());
  }

  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  std::memcpy(address.sun_path, bind_path.c_str(), bind_path.size() + 1);

  // Create the socket with its final permissions so there is no chmod() window.
  const mode_t previous_umask = ::umask(static_cast<mode_t>(0777 & ~m_options.socket_mode));
  const int bind_result = ::bind(fd, reinterpret_cast<const sockaddr *>(&address), sizeof(address));
  ::umask(previous_umask);
  if (bind_result < 0) {
    const std::string message = std::string("bind: ") + std::strerror(errno);
    ::close(fd);
    return std::unexpected(message);
  }
  if (::chmod(bind_path.c_str(), static_cast<mode_t>(m_options.socket_mode)) < 0) {
    const std::string message = std::string("chmod: ") + std::strerror(errno);
    ::close(fd);
    ::unlink(bind_path.c_str());
    return std::unexpected(message);
  }
  if (::listen(fd, m_options.listen_backlog) < 0) {
    const std::string message = std::string("listen: ") + std::strerror(errno);
    ::close(fd);
    ::unlink(bind_path.c_str());
    return std::unexpected(message);
  }
  if (use_temporary && ::rename(bind_path.c_str(), m_options.socket_path.c_str()) < 0) {
    const std::string message = std::string("rename: ") + std::strerror(errno);
    ::close(fd);
    ::unlink(bind_path.c_str());
    return std::unexpected(message);
  }

  m_listen_fd.store(fd);
  m_owns_socket = true;
  return {};
}

void Server::serve() {
  const int listen_fd = m_listen_fd.load();
  if (listen_fd < 0) {
    return;
  }

  {
    std::lock_guard lock(m_mutex);
    m_stopping = false;
  }
  const std::size_t workers = m_options.worker_threads == 0 ? 1 : m_options.worker_threads;
  const std::size_t max_queue = std::max<std::size_t>(workers * 8, 16);
  m_workers.reserve(workers);
  for (std::size_t i = 0; i < workers; ++i) {
    m_workers.emplace_back([this] { worker_loop(); });
  }

  while (true) {
    {
      std::lock_guard lock(m_mutex);
      if (m_stopping) {
        break;
      }
    }

    pollfd descriptor{};
    descriptor.fd = listen_fd;
    descriptor.events = POLLIN;
    const int ready = ::poll(&descriptor, 1, 500);
    if (ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if (ready == 0) {
      continue;
    }

    const int accepted = ::accept(listen_fd, nullptr, nullptr);
    if (accepted < 0) {
      if (errno == EINTR || errno == ECONNABORTED || errno == EPROTO) {
        continue;
      }
      // Descriptor or memory exhaustion: back off instead of spinning at 100% CPU
      // (poll() keeps the listener readable while the backlog is full).
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
      continue;
    }

    Connection connection{.fd = accepted};
    {
      std::unique_lock lock(m_mutex);
      // Apply backpressure: stop accepting while the queue is full so a
      // connection flood cannot grow it without bound.
      m_space.wait(lock, [this, max_queue] { return m_stopping || m_queue.size() < max_queue; });
      if (m_stopping) {
        ::close(accepted);
        break;
      }
      m_queue.push_back(std::move(connection));
    }
    m_condition.notify_one();
  }

  {
    std::lock_guard lock(m_mutex);
    m_stopping = true;
  }
  m_condition.notify_all();
  m_space.notify_all();
  for (auto &worker : m_workers) {
    worker.request_stop();
  }
  m_workers.clear();
}

std::expected<void, std::string> Server::run() {
  if (m_listen_fd.load() < 0) {
    auto result = bind();
    if (!result.has_value()) {
      return result;
    }
  }
  serve();
  return {};
}

void Server::shutdown() {
  {
    std::lock_guard lock(m_mutex);
    m_stopping = true;
  }
  m_condition.notify_all();
  m_space.notify_all();

  const int fd = m_listen_fd.exchange(-1);
  if (fd >= 0) {
    ::shutdown(fd, SHUT_RDWR);
    ::close(fd);
  }
  if (m_owns_socket && !m_options.socket_path.empty()) {
    ::unlink(m_options.socket_path.c_str());
    m_owns_socket = false;
  }
}

bool Server::dequeue(Connection &connection) {
  std::unique_lock lock(m_mutex);
  m_condition.wait(lock, [this] { return m_stopping || !m_queue.empty(); });
  if (m_queue.empty()) {
    return false;
  }
  connection = std::move(m_queue.front());
  m_queue.pop_front();
  m_space.notify_one();
  return true;
}

void Server::worker_loop() {
  while (true) {
    Connection connection;
    if (!dequeue(connection)) {
      return;
    }
    handle_connection(std::move(connection));
  }
}

void Server::handle_connection(Connection connection) {
  set_socket_timeout(connection.fd, m_options.connection_timeout_seconds);

  while (true) {
    CgiRequest cgi;
    bool have_begin = false;
    bool keep_connection = false;
    bool body_too_large = false;
    std::uint16_t request_id = 1;
    bool stdin_complete = false;

    while (!stdin_complete) {
      const auto header = read_record_header(connection.fd);
      if (!header.has_value()) {
        ::close(connection.fd);
        return;
      }
      if (header->version != kVersion) {
        ::close(connection.fd);
        return;
      }

      std::string content(header->content_length, '\0');
      if (header->content_length > 0 && !read_exact(connection.fd, content.data(), content.size())) {
        ::close(connection.fd);
        return;
      }
      if (!skip_padding(connection.fd, header->padding_length)) {
        ::close(connection.fd);
        return;
      }

      switch (header->type) {
      case RecordType::BeginRequest:
        if (content.size() < 3 || have_begin) {
          ::close(connection.fd);
          return;
        }
        request_id = header->request_id;
        keep_connection = (static_cast<unsigned char>(content[2]) & kKeepConnectionFlag) != 0;
        have_begin = true;
        if (((static_cast<unsigned char>(content[0]) << 8U) | static_cast<unsigned char>(content[1])) !=
            kResponderRole) {
          send_end_request(connection.fd, request_id, kUnknownRole);
          ::close(connection.fd);
          return;
        }
        break;

      case RecordType::Params:
        if (!have_begin || header->request_id != request_id) {
          // Never merge parameters from a different request on a multiplexed
          // connection.
          break;
        }
        if (!content.empty()) {
          auto decoded = decode_nv_pairs(content);
          if (!decoded.has_value()) {
            ::close(connection.fd);
            return;
          }
          for (auto &[name, value] : *decoded) {
            cgi.params.insert_or_assign(std::move(name), std::move(value));
          }
        }
        break;

      case RecordType::Stdin:
        if (!have_begin || header->request_id != request_id) {
          break;
        }
        if (content.empty()) {
          stdin_complete = true;
          break;
        }
        if (!body_too_large) {
          if (cgi.body.size() + content.size() > m_options.max_request_bytes) {
            body_too_large = true;
            cgi.body.clear();
          } else {
            cgi.body += content;
          }
        }
        break;

      case RecordType::AbortRequest:
        // An abort only applies to the request it names; another request's
        // abort must not tear down this one.
        if (have_begin && header->request_id == request_id) {
          ::close(connection.fd);
          return;
        }
        break;

      default:
        break;
      }
    }

    if (!have_begin) {
      ::close(connection.fd);
      return;
    }

    http::Response response;
    http::Request request;
    if (body_too_large) {
      response = simple_response(413, static_cast<int>(WeaveCode::SizeLimitExceeded));
    } else {
      try {
        request = to_http_request(cgi);
        response = m_handler(request);
      } catch (const std::exception &) {
        response = simple_response(500, static_cast<int>(WeaveCode::Unknown));
      } catch (...) {
        response = simple_response(500, static_cast<int>(WeaveCode::Unknown));
      }
    }
    // Request bodies may contain credentials; do not leave them in memory after
    // the handler returns.
    wipe_bytes(request.body);
    wipe_bytes(cgi.body);

    send_records(connection.fd, request_id, encode_cgi_response(response));
    send_end_request(connection.fd, request_id);

    if (!keep_connection) {
      break;
    }
  }

  ::close(connection.fd);
}

} // namespace ffsync::fastcgi
