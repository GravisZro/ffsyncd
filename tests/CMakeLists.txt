cmake_minimum_required(VERSION 3.25)

# Each component gets its own test binary so failures are attributable and
# CTest reports them separately.
function(add_sync_test name)
    add_executable(${name} ${ARGN} test_main.cpp)
    target_link_libraries(${name} PRIVATE ffsync_core)
    target_compile_options(${name} PRIVATE -Wall -Wextra -Wpedantic
        -Wno-missing-field-initializers)
    add_test(NAME ${name} COMMAND ${name})
endfunction()

add_sync_test(test_codec test_codec.cpp)
add_sync_test(test_crypto test_crypto.cpp)
add_sync_test(test_jwe test_jwe.cpp)
add_sync_test(test_sync_timestamp test_sync_timestamp.cpp)
add_sync_test(test_settings test_settings.cpp)
add_sync_test(test_cli test_cli.cpp)
add_sync_test(test_http test_http.cpp)
add_sync_test(test_fastcgi test_fastcgi.cpp)
add_sync_test(test_auth test_auth.cpp)
add_sync_test(test_hawk test_hawk.cpp)
add_sync_test(test_login_throttle test_login_throttle.cpp)
add_sync_test(test_sqlite_storage_db test_sqlite_storage_db.cpp)
add_sync_test(test_fxa test_fxa.cpp)
add_sync_test(test_server test_server.cpp)
add_sync_test(test_handlers test_handlers.cpp)
