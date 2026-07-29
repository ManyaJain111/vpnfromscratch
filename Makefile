# Makefile — alternative build for when cmake is not available
# Usage:
#   make          → build server, client, keygen, and all tests
#   make tests    → build and run unit tests
#   make clean    → remove build artifacts
#
# Requires: g++, openssl-devel (headers in /usr/include/openssl)
# Install on Fedora/RHEL: sudo dnf install -y gcc-c++ cmake openssl-devel
# Install on Ubuntu/Debian: sudo apt install -y g++ cmake libssl-dev

CXX      := g++
CXXFLAGS := -std=c++17 -Wall -Wextra -Wpedantic \
            -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
            -Iinclude
LDFLAGS  := -lssl -lcrypto

# Core library objects
CORE_SRC := src/tun.cpp src/crypto.cpp src/handshake.cpp src/session.cpp
CORE_OBJ := $(CORE_SRC:.cpp=.o)

TARGETS  := server client keygen test_crypto test_handshake test_replay

.PHONY: all tests clean

all: $(TARGETS)

# Compile rule
%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

# Executables
server: src/server.o $(CORE_OBJ)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

client: src/client.o $(CORE_OBJ)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

keygen: keygen/keygen.o $(CORE_OBJ)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

test_crypto: tests/test_crypto.o $(CORE_OBJ)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

test_handshake: tests/test_handshake.o $(CORE_OBJ)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

test_replay: tests/test_replay.o $(CORE_OBJ)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

tests: test_crypto test_handshake test_replay
	@echo "\n=== Running test_crypto ==="
	./test_crypto
	@echo "\n=== Running test_handshake ==="
	./test_handshake
	@echo "\n=== Running test_replay ==="
	./test_replay

clean:
	rm -f $(CORE_OBJ) src/server.o src/client.o keygen/keygen.o \
	      tests/test_crypto.o tests/test_handshake.o tests/test_replay.o \
	      $(TARGETS)
