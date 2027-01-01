// SPDX-License-Identifier: MPL-2.0

#include "auth.hpp"

#include <pwd.h>
#include <security/pam_appl.h>
#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <utility>
#include <vector>

#include "codec.hpp"

namespace ffsync {

static constexpr std::string_view kBasicScheme = "basic";

static std::string to_lower(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

static bool constant_time_equal(std::string_view left, std::string_view right) {
  if (left.size() != right.size()) {
    return false;
  }
  unsigned int difference = 0;
  for (std::size_t i = 0; i < left.size(); ++i) {
    difference |= static_cast<unsigned char>(left[i]) ^ static_cast<unsigned char>(right[i]);
  }
  return difference == 0;
}

struct PamConversationContext {
  std::string_view username;
  std::string_view password;
};

static int conversation(int message_count, const struct pam_message **messages, struct pam_response **responses,
                        void *data) {
  if (message_count <= 0 || messages == nullptr || responses == nullptr || data == nullptr) {
    return PAM_CONV_ERR;
  }

  auto *context = static_cast<PamConversationContext *>(data);
  auto *answers =
      static_cast<pam_response *>(std::calloc(static_cast<std::size_t>(message_count), sizeof(pam_response)));
  if (answers == nullptr) {
    return PAM_BUF_ERR;
  }

  for (int i = 0; i < message_count; ++i) {
    const pam_message *message = messages[i];
    if (message == nullptr) {
      std::free(answers);
      return PAM_CONV_ERR;
    }
    switch (message->msg_style) {
    case PAM_PROMPT_ECHO_OFF: {
      answers[i].resp = ::strndup(context->password.data(), context->password.size());
      break;
    }
    case PAM_PROMPT_ECHO_ON: {
      answers[i].resp = ::strndup(context->username.data(), context->username.size());
      break;
    }
    case PAM_ERROR_MSG:
    case PAM_TEXT_INFO:
      // No response expected.
      break;
    default:
      for (int j = 0; j < i; ++j) {
        std::free(answers[j].resp);
      }
      std::free(answers);
      return PAM_CONV_ERR;
    }
  }

  *responses = answers;
  return PAM_SUCCESS;
}

static std::expected<std::uint64_t, ApiError> linux_uid(std::string_view username) {
  const std::string name(username);
  long suggested = ::sysconf(_SC_GETPW_R_SIZE_MAX);
  if (suggested < 0) {
    suggested = 16384;
  }

  std::vector<char> buffer(static_cast<std::size_t>(suggested));
  passwd entry{};
  passwd *result = nullptr;
  const int status = ::getpwnam_r(name.c_str(), &entry, buffer.data(), buffer.size(), &result);
  if (status != 0) {
    // ERANGE/ENOMEM/EIO are lookup failures, not an unknown user.
    return std::unexpected(ApiError::internal("User lookup failed"));
  }
  if (result == nullptr) {
    return std::unexpected(ApiError::unauthorized("Unknown user"));
  }
  return static_cast<std::uint64_t>(entry.pw_uid);
}

BasicCredentials::BasicCredentials(std::string username, std::string password)
    : m_username(std::move(username)), m_password(std::move(password)) {}

BasicCredentials::BasicCredentials(BasicCredentials &&other) noexcept
    : m_username(std::move(other.m_username)), m_password(std::move(other.m_password)) {
  other.wipe();
}

BasicCredentials &BasicCredentials::operator=(BasicCredentials &&other) noexcept {
  if (this != &other) {
    wipe();
    m_username = std::move(other.m_username);
    m_password = std::move(other.m_password);
    other.wipe();
  }
  return *this;
}

BasicCredentials::~BasicCredentials() { wipe(); }

void BasicCredentials::wipe() noexcept {
  if (!m_password.empty()) {
    ::explicit_bzero(m_password.data(), m_password.size());
  }
  m_password.clear();
}

std::optional<BasicCredentials> parse_basic_authorization(std::string_view header) {
  const auto space = header.find(' ');
  if (space == std::string_view::npos) {
    return std::nullopt;
  }
  if (to_lower(header.substr(0, space)) != kBasicScheme) {
    return std::nullopt;
  }

  std::string_view encoded = header.substr(space + 1);
  while (!encoded.empty() && (encoded.front() == ' ' || encoded.front() == '\t')) {
    encoded.remove_prefix(1);
  }
  while (!encoded.empty() && (encoded.back() == ' ' || encoded.back() == '\t')) {
    encoded.remove_suffix(1);
  }
  if (encoded.empty()) {
    return std::nullopt;
  }

  auto decoded = codec::base64_decode(encoded);
  if (!decoded.has_value() || decoded->empty()) {
    return std::nullopt;
  }

  // The decoded buffer contains the password; wipe it on every exit path.
  struct BufferWipe {
    std::vector<std::byte> &data;
    ~BufferWipe() {
      if (!data.empty()) {
        ::explicit_bzero(data.data(), data.size());
      }
    }
  } wipe{*decoded};

  std::string_view text(reinterpret_cast<const char *>(decoded->data()), decoded->size());
  if (text.find('\0') != std::string_view::npos) {
    return std::nullopt;
  }
  const auto colon = text.find(':');
  if (colon == std::string_view::npos || colon == 0) {
    return std::nullopt;
  }

  return BasicCredentials(std::string(text.substr(0, colon)), std::string(text.substr(colon + 1)));
}

PamAuthenticator::PamAuthenticator(std::string service) : m_service(std::move(service)) {}

std::expected<UserIdentity, ApiError> PamAuthenticator::authenticate(std::string_view username,
                                                                     std::string_view password) {
  if (username.empty() || m_service.empty()) {
    return std::unexpected(ApiError::unauthorized("Invalid credentials"));
  }
  if (username.find('\0') != std::string_view::npos || password.find('\0') != std::string_view::npos) {
    return std::unexpected(ApiError::unauthorized("Invalid credentials"));
  }

  PamConversationContext context{.username = username, .password = password};
  pam_conv conversation_config{.conv = &conversation, .appdata_ptr = &context};

  const std::string name(username);
  pam_handle_t *handle = nullptr;
  int status = ::pam_start(m_service.c_str(), name.c_str(), &conversation_config, &handle);
  if (status != PAM_SUCCESS) {
    return std::unexpected(ApiError::unauthorized("Authentication failed"));
  }

  status = ::pam_authenticate(handle, 0);
  if (status == PAM_SUCCESS) {
    status = ::pam_acct_mgmt(handle, 0);
  }
  ::pam_end(handle, status);
  if (status != PAM_SUCCESS) {
    return std::unexpected(ApiError::unauthorized("Authentication failed"));
  }

  auto uid = linux_uid(username);
  if (!uid.has_value()) {
    return std::unexpected(uid.error());
  }
  return UserIdentity{.username = name, .uid = *uid};
}

StaticAuthenticator::StaticAuthenticator(std::map<std::string, Entry, std::less<>> users) : m_users(std::move(users)) {}

std::expected<UserIdentity, ApiError> StaticAuthenticator::authenticate(std::string_view username,
                                                                        std::string_view password) {
  const auto entry = m_users.find(username);
  if (entry == m_users.end() || !constant_time_equal(entry->second.password, password)) {
    return std::unexpected(ApiError::unauthorized("Invalid credentials"));
  }
  return UserIdentity{.username = entry->first, .uid = entry->second.uid};
}

} // namespace ffsync
