// SPDX-License-Identifier: MPL-2.0

#include <exception>
#include <iostream>

#include "test_harness.hpp"

int main() {
    std::size_t failed = 0;
    std::size_t passed = 0;
    for (const auto& test : ffsync::testing::registry()) {
        try {
            test.function();
            ++passed;
            std::cout << "[ OK ] " << test.name << '\n';
        } catch (const std::exception& error) {
            ++failed;
            std::cout << "[FAIL] " << test.name << ": " << error.what() << '\n';
        } catch (...) {
            ++failed;
            std::cout << "[FAIL] " << test.name << ": unknown exception\n";
        }
    }
    std::cout << passed << " passed, " << failed << " failed\n";
    return failed == 0 ? 0 : 1;
}
