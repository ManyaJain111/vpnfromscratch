cmake_minimum_required(VERSION 3.16)
project(vpn CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ── Compiler hardening flags ─────────────────────────────────────────────────
add_compile_options(
    -Wall -Wextra -Wpedantic
    -fstack-protector-strong
    -D_FORTIFY_SOURCE=2
)

# ── OpenSSL ──────────────────────────────────────────────────────────────────
find_package(OpenSSL REQUIRED)
message(STATUS "OpenSSL version: ${OPENSSL_VERSION}")
message(STATUS "OpenSSL include: ${OPENSSL_INCLUDE_DIR}")

# ── Shared include directory ─────────────────────────────────────────────────
include_directories(include)

# ── vpncore — static library shared by server, client, and tests ─────────────
add_library(vpncore STATIC
    src/tun.cpp
    src/crypto.cpp
    src/handshake.cpp
    src/session.cpp
)
target_include_directories(vpncore PUBLIC include)
target_link_libraries(vpncore OpenSSL::SSL OpenSSL::Crypto)

# ── server ───────────────────────────────────────────────────────────────────
add_executable(server src/server.cpp)
target_link_libraries(server vpncore)

# ── client ───────────────────────────────────────────────────────────────────
add_executable(client src/client.cpp)
target_link_libraries(client vpncore)

# ── keygen ───────────────────────────────────────────────────────────────────
add_executable(keygen keygen/keygen.cpp)
target_include_directories(keygen PRIVATE include)
target_link_libraries(keygen vpncore)

# ── Unit tests ───────────────────────────────────────────────────────────────
enable_testing()

foreach(TEST_NAME test_crypto test_handshake test_replay)
    add_executable(${TEST_NAME} tests/${TEST_NAME}.cpp)
    target_include_directories(${TEST_NAME} PRIVATE include)
    target_link_libraries(${TEST_NAME} vpncore)
    add_test(NAME ${TEST_NAME} COMMAND ${TEST_NAME})
endforeach()

# ── Build instructions (printed at configure time) ──────────────────────────
message(STATUS "")
message(STATUS "Build:         cmake --build .")
message(STATUS "Run tests:     ctest --output-on-failure")
message(STATUS "Generate keys: ./keygen server && ./keygen client")
message(STATUS "Start server:  sudo ./server --priv server_private.key --pub server_public.key")
message(STATUS "Start client:  sudo ./client --server <IP> --srvpub server_public.key")
