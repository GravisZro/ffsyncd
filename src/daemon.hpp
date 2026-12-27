// SPDX-License-Identifier: MPL-2.0
//
// POSIX daemonization helpers.

#pragma once

#include <expected>
#include <string>

namespace ffsync {

// Detach from the controlling terminal, run in a new session and redirect
// stdin/stdout/stderr to /dev/null. The caller must bind any listening
// sockets before calling this; inherited descriptors other than stdio are
// left open.
[[nodiscard]] std::expected<void, std::string> daemonize();

}  // namespace ffsync
