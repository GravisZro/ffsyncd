// SPDX-License-Identifier: MPL-2.0
//
// A tiny test harness: tests register themselves and test_main runs them all.
// Assertions throw, so a failing CHECK aborts only the current test.

#pragma once

#include <exception>
#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace ffsync::testing {

struct TestCase {
  std::string name;
  std::function<void()> function;
};

inline std::vector<TestCase> &registry() {
  static std::vector<TestCase> tests;
  return tests;
}

class Registrar {
public:
  Registrar(std::string name, std::function<void()> function) {
    registry().push_back(TestCase{std::move(name), std::move(function)});
  }
};

class AssertionFailure : public std::exception {
public:
  explicit AssertionFailure(std::string message) : message_(std::move(message)) {}
  [[nodiscard]] const char *what() const noexcept override { return message_.c_str(); }

private:
  std::string message_;
};

[[noreturn]] inline void fail(const char *file, int line, const std::string &message) {
  std::ostringstream stream;
  stream << file << ':' << line << ": " << message;
  throw AssertionFailure(stream.str());
}

template <typename Left, typename Right>
void check_equal(const char *file, int line, const Left &left, const Right &right, const char *left_text,
                 const char *right_text) {
  if (!(left == right)) {
    std::ostringstream stream;
    stream << left_text << " == " << right_text;
    fail(file, line, stream.str());
  }
}

} // namespace ffsync::testing

#define SYNC_TEST(suite, name)                                                                                         \
  static void suite##_##name##_impl();                                                                                 \
  static const ::ffsync::testing::Registrar suite##_##name##_registrar(#suite "." #name, &suite##_##name##_impl);      \
  static void suite##_##name##_impl()

#define CHECK(condition)                                                                                               \
  do {                                                                                                                 \
    if (!(condition)) {                                                                                                \
      ::ffsync::testing::fail(__FILE__, __LINE__, #condition);                                                         \
    }                                                                                                                  \
  } while (false)

#define CHECK_EQ(left, right) ::ffsync::testing::check_equal(__FILE__, __LINE__, (left), (right), #left, #right)

#define REQUIRE(condition) CHECK(condition)
