cmake_minimum_required(VERSION 3.25)

project(ffsyncd
    VERSION 0.1.0
    DESCRIPTION "Firefox Sync storage and FxA-compatible provider (C++23 FastCGI)"
    LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

option(SYNC_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(SYNC_BUILD_TESTS "Build the unit test suite" ON)

find_package(OpenSSL REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(Threads REQUIRED)
find_path(PAM_INCLUDE_DIR security/pam_appl.h REQUIRED)
find_library(PAM_LIBRARY pam REQUIRED)

set(SYNC_JSON_INCLUDE_DIR
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/json/single_include"
    CACHE PATH "Directory containing nlohmann/json.hpp")

if(NOT EXISTS "${SYNC_JSON_INCLUDE_DIR}/nlohmann/json.hpp")
    message(FATAL_ERROR
        "nlohmann/json.hpp not found under ${SYNC_JSON_INCLUDE_DIR}. "
        "Initialise the submodule with: git submodule update --init --recursive")
endif()

add_library(ffsync_core STATIC
    lib/base64.cpp
    lib/crypto.cpp
    lib/jwe.cpp
    lib/errors.cpp
    lib/sync_timestamp.cpp
    lib/settings.cpp
    lib/cli.cpp
    lib/daemon.cpp
    lib/http.cpp
    lib/fastcgi.cpp
    lib/auth.cpp
    lib/hawk.cpp
    lib/fxa.cpp
    lib/sqlite_storage_db.cpp
    lib/handlers.cpp
    lib/server.cpp
)

target_include_directories(ffsync_core
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${SYNC_JSON_INCLUDE_DIR}"
        "${PAM_INCLUDE_DIR}"
)

target_link_libraries(ffsync_core
    PUBLIC
        OpenSSL::Crypto
        SQLite::SQLite3
        Threads::Threads
        "${PAM_LIBRARY}"
)

target_compile_options(ffsync_core PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wshadow
    -Wnon-virtual-dtor -Wold-style-cast
)
if(SYNC_WARNINGS_AS_ERRORS)
    target_compile_options(ffsync_core PRIVATE -Werror)
endif()

add_executable(ffsyncd apps/syncserver_main.cpp)
target_link_libraries(ffsyncd PRIVATE ffsync_core)

install(TARGETS ffsyncd RUNTIME DESTINATION bin)

if(SYNC_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
