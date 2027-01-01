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

std::expected<void, std::string> daemonize() {
  pid_t pid = ::fork();
  if (pid < 0) {
    return std::unexpected(errno_message("fork"));
  }
  if (pid > 0) {
    // The original process returns control to the caller/shell.
    std::_Exit(EXIT_SUCCESS);
  }

  if (::setsid() < 0) {
    return std::unexpected(errno_message("setsid"));
  }

  // A second fork ensures the daemon can never acquire a controlling
  // terminal again.
  pid = ::fork();
  if (pid < 0) {
    return std::unexpected(errno_message("fork"));
  }
  if (pid > 0) {
    std::_Exit(EXIT_SUCCESS);
  }

  // Do not keep the invoking directory pinned or inherit relative paths.
  if (::chdir("/") < 0) {
    return std::unexpected(errno_message("chdir"));
  }

  const int null_fd = ::open("/dev/null", O_RDWR);
  if (null_fd < 0) {
    return std::unexpected(errno_message("open /dev/null"));
  }
  for (const int target : {STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO}) {
    if (::dup2(null_fd, target) < 0) {
      const std::string message = errno_message("dup2");
      ::close(null_fd);
      return std::unexpected(message);
    }
  }
  if (null_fd > STDERR_FILENO) {
    ::close(null_fd);
  }
  return {};
}

} // namespace ffsync
