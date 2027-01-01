// SPDX-License-Identifier: MPL-2.0

#include "daemon.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <string_view>

namespace ffsync {

static std::string errno_message(std::string_view operation) {
  return std::string(operation) + ": " + std::strerror(errno);
}

// A single byte is written by the daemon once it is fully set up. The original
// process blocks on the read end so that startup failures are reflected in its
// exit status instead of being lost after the fork.
static constexpr char kStatusOk = 0;

static void write_status(int fd, char status) {
  ssize_t written = 0;
  do {
    written = ::write(fd, &status, 1);
  } while (written < 0 && errno == EINTR);
}

// Move a descriptor above stderr so that the stdio redirection cannot clobber it.
static int move_fd_above_stderr(int fd) {
  if (fd > STDERR_FILENO) {
    return fd;
  }
  const int moved = ::fcntl(fd, F_DUPFD, STDERR_FILENO + 1);
  if (moved < 0) {
    return -1;
  }
  ::close(fd);
  return moved;
}

std::expected<void, std::string> daemonize() {
  int status_pipe[2];
  if (::pipe(status_pipe) < 0) {
    return std::unexpected(errno_message("pipe"));
  }
  const int read_fd = move_fd_above_stderr(status_pipe[0]);
  if (read_fd < 0) {
    const std::string message = errno_message("fcntl");
    ::close(status_pipe[0]);
    ::close(status_pipe[1]);
    return std::unexpected(message);
  }
  const int write_fd = move_fd_above_stderr(status_pipe[1]);
  if (write_fd < 0) {
    const std::string message = errno_message("fcntl");
    ::close(read_fd);
    ::close(status_pipe[1]);
    return std::unexpected(message);
  }
  ::fcntl(read_fd, F_SETFD, FD_CLOEXEC);
  ::fcntl(write_fd, F_SETFD, FD_CLOEXEC);

  pid_t pid = ::fork();
  if (pid < 0) {
    const std::string message = errno_message("fork");
    ::close(read_fd);
    ::close(write_fd);
    return std::unexpected(message);
  }
  if (pid > 0) {
    // The original process returns control to the caller/shell once the daemon
    // reports success (or closes the pipe after a failure).
    ::close(write_fd);
    char status = -1;
    ssize_t received = 0;
    do {
      received = ::read(read_fd, &status, 1);
    } while (received < 0 && errno == EINTR);
    ::close(read_fd);
    std::_Exit(received == 1 && status == kStatusOk ? EXIT_SUCCESS : EXIT_FAILURE);
  }

  ::close(read_fd);
  const int status_fd = write_fd;

  if (::setsid() < 0) {
    const std::string message = errno_message("setsid");
    ::close(status_fd);
    return std::unexpected(message);
  }

  // A second fork ensures the daemon can never acquire a controlling
  // terminal again.
  pid = ::fork();
  if (pid < 0) {
    const std::string message = errno_message("fork");
    ::close(status_fd);
    return std::unexpected(message);
  }
  if (pid > 0) {
    // The intermediate child exits; the grandchild keeps the status pipe open.
    std::_Exit(EXIT_SUCCESS);
  }

  // Do not keep the invoking directory pinned or inherit relative paths.
  if (::chdir("/") < 0) {
    const std::string message = errno_message("chdir");
    ::close(status_fd);
    return std::unexpected(message);
  }

  const int null_fd = ::open("/dev/null", O_RDWR);
  if (null_fd < 0) {
    const std::string message = errno_message("open /dev/null");
    ::close(status_fd);
    return std::unexpected(message);
  }
  for (const int target : {STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO}) {
    if (::dup2(null_fd, target) < 0) {
      const std::string message = errno_message("dup2");
      ::close(null_fd);
      ::close(status_fd);
      return std::unexpected(message);
    }
  }
  if (null_fd > STDERR_FILENO) {
    ::close(null_fd);
  }

  write_status(status_fd, kStatusOk);
  ::close(status_fd);
  return {};
}

} // namespace ffsync
