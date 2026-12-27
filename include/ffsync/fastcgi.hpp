// SPDX-License-Identifier: MPL-2.0
//
// FastCGI transport.
//
// The application is a FastCGI responder: it speaks the FastCGI protocol over
// a Unix domain socket (or an inherited listening descriptor) and never opens
// a TCP port or terminates TLS itself. The front-end web server owns
// connections, TLS and HTTP framing, and forwards CGI parameters plus the
// request body.
//
// The record layout follows the FastCGI specification:
// https://fastcgi-archives.github.io/FastCGI_Specification.html

#pragma once

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "ffsync/http.hpp"

namespace ffsync::fastcgi {

enum class RecordType : std::uint8_t {
    Unknown = 0,
    BeginRequest = 1,
    AbortRequest = 2,
    EndRequest = 3,
    Params = 4,
    Stdin = 5,
    Stdout = 6,
    Stderr = 7,
    Data = 8,
};

struct ServerOptions {
    // Path of the Unix socket to create. Ignored when `listen_fd` is set.
    std::string socket_path = "syncserver.sock";
    // An already-listening descriptor (systemd socket activation, spawn-fcgi,
    // or a test socketpair). -1 means "create the Unix socket".
    int listen_fd = -1;
    // Permissions applied to the created socket.
    unsigned socket_mode = 0660U;
    std::size_t max_request_bytes = 3U * 1024U * 1024U;
    std::size_t worker_threads = 4;
    int listen_backlog = 128;
    int connection_timeout_seconds = 30;
};

// The raw CGI parameters and body of one request.
struct CgiRequest {
    std::map<std::string, std::string, std::less<>> params;
    std::string body;
};

// Translate CGI/FastCGI parameters into the transport-neutral request type
// used by the handlers. REQUEST_URI is preferred, falling back to
// SCRIPT_NAME/PATH_INFO; HTTP_* parameters become lower-case headers.
[[nodiscard]] http::Request to_http_request(const CgiRequest& request);

// Render a response as a CGI response: a `Status:` header line, the response
// headers, a blank line, then the body. Hop-by-hop headers are dropped because
// the front-end server owns the connection.
[[nodiscard]] std::string encode_cgi_response(const http::Response& response);

// FastCGI name/value pair encoding (used for PARAMS records).
[[nodiscard]] std::string encode_nv_pairs(
    const std::map<std::string, std::string, std::less<>>& pairs);
[[nodiscard]] std::expected<std::map<std::string, std::string, std::less<>>, std::string>
decode_nv_pairs(std::string_view data);

// Encode one complete FastCGI record, including padding.
[[nodiscard]] std::string encode_record(RecordType type, std::uint16_t request_id,
                                        std::string_view content);

class Server {
  public:
    using Handler = std::function<http::Response(const http::Request&)>;

    Server(ServerOptions options, Handler handler);
    ~Server();

    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    // Create or adopt the listening socket.
    [[nodiscard]] std::expected<void, std::string> bind();
    // Accept and serve connections until shutdown().
    void serve();
    [[nodiscard]] std::expected<void, std::string> run();
    void shutdown();

    [[nodiscard]] const std::string& socket_path() const { return options_.socket_path; }

  private:
    struct Connection {
        int fd = -1;
    };

    void worker_loop();
    void handle_connection(Connection connection);
    [[nodiscard]] bool dequeue(Connection& connection);

    ServerOptions options_;
    Handler handler_;
    std::atomic<int> listen_fd_{-1};
    bool owns_socket_ = false;

    std::mutex mutex_;
    std::condition_variable condition_;
    std::deque<Connection> queue_;
    bool stopping_ = false;
    std::vector<std::jthread> workers_;
};

}  // namespace ffsync::fastcgi
