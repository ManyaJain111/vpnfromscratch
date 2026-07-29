# Noise-based UDP VPN in C++

A custom, modern C++17 virtual private network (VPN) implementation built on Linux **TUN devices**, **UDP transport**, **Noise_IK protocol handshake**, and **ChaCha20-Poly1305 AEAD** per-packet encryption.

Designed from the ground up to replace legacy TCP/AES-CBC toy implementations with production-inspired security principles used by WireGuard and IPsec.

---

## ⚡ Key Architectural Features

* **UDP Transport**: Prevents TCP-over-TCP meltdown by operating directly on datagram sockets.
* **Noise_IK Handshake**: Modern 2-message Curve25519 key exchange providing mutual authentication, client identity hiding, and forward secrecy.
* **ChaCha20-Poly1305 AEAD Encryption**: Every packet contains a 16-byte Poly1305 tag for message integrity and authenticity, using 96-bit nonces strictly derived from monotonic sequence numbers.
* **Replay Protection**: Per-session 64-packet sliding window implementation (RFC 4303) that drops duplicate or out-of-window datagrams before decryption.
* **Multi-Client Server**: Non-blocking `epoll` event loop capable of routing traffic between multiple peers, assigning virtual IPs (`10.8.0.0/24`), and supporting seamless peer IP/port roaming.
* **Periodic Rekeying**: Sessions automatically trigger a Noise handshake rekey after $2^{30}$ packets or 3 minutes.
* **Automated Routing & NAT**: Included scripts configure `iptables` NAT (MASQUERADE), IP forwarding, and client default routes automatically.

---

## 📂 Codebase Architecture

```
Vpn-main/
├── CMakeLists.txt         # Primary CMake build system
├── Makefile               # Fallback GNU Makefile
├── DESIGN.md              # Security analysis & WireGuard design comparison
├── include/
│   ├── common.h           # Shared constants, header formats, and nonce helpers
│   ├── crypto.h           # ChaCha20-Poly1305 OpenSSL EVP wrappers
│   ├── handshake.h        # Noise_IK_25519_ChaChaPoly_SHA256 state machine
│   ├── session.h          # Peer state, sliding window replay, and IP pool
│   └── tun.h              # TUN device creation and net interface configuration
├── src/
│   ├── crypto.cpp         # AEAD encryption / decryption implementation
│   ├── handshake.cpp      # Noise_IK handshake state transition logic
│   ├── session.cpp         # Session GC, replay window bitmask operations
│   ├── tun.cpp            # ioctl(TUNSETIFF) allocation & IP helpers
│   ├── server.cpp         # Multi-client UDP server epoll loop
│   └── client.cpp         # Client loop with automatic rekeying & reconnect
├── keygen/
│   └── keygen.cpp         # Curve25519 static keypair generator
├── tests/
│   ├── test_crypto.cpp    # Unit tests for AEAD roundtrip & tamper rejection
│   ├── test_handshake.cpp # Loopback Noise_IK key exchange unit tests
│   └── test_replay.cpp    # RFC 4303 sliding window boundary unit tests
└── scripts/
    ├── setup_server.sh    # Server NAT & IP forwarding configuration script
    └── setup_client.sh    # Client routing setup script
```

---

## 🧰 Prerequisites

### Fedora / RHEL
```bash
sudo dnf install -y gcc-c++ cmake openssl-devel
```

### Ubuntu / Debian
```bash
sudo apt update
sudo apt install -y build-essential cmake libssl-dev
```

---

## 🛠️ Building & Unit Testing

### Build with CMake (Recommended)
```bash
mkdir -p build && cd build
cmake ..
make -j$(nproc)

# Run isolated unit tests (AEAD, Handshake, Replay Protection)
ctest --output-on-failure
```

### Build with Makefile
```bash
make -j$(nproc)

# Run unit tests
make tests
```

---

## 🚀 Quickstart Guide

### 1. Generate Static Keypairs
Before running the VPN, generate static Curve25519 keypairs for both server and client:

```bash
./build/keygen server
./build/keygen client
```
This generates `server_private.key`, `server_public.key`, `client_private.key`, and `client_public.key`.

### 2. Start the Server (Terminal 1)
```bash
# Set up IP forwarding and NAT (MASQUERADE) rules
sudo ./scripts/setup_server.sh tun0

# Launch the server
sudo ./build/server --priv server_private.key --pub server_public.key
```

### 3. Start the Client (Terminal 2)
```bash
# Configure client virtual IP (10.8.0.2) and tunnel default route
sudo ./scripts/setup_client.sh 127.0.0.1 tun1 10.8.0.2

# Launch the client
sudo ./build/client --server 127.0.0.1 \
                    --srvpub server_public.key \
                    --priv client_private.key \
                    --pub client_public.key
```

### 4. Test Traffic Flow (Terminal 3)
```bash
# Ping the VPN server over the tunnel
ping 10.8.0.1
```

---

## 📖 Deep-Dive Security & Design Documentation

For an in-depth security analysis, Noise protocol state transition diagrams, wire formats, and a detailed breakdown of how this design compares to WireGuard and OpenVPN, check out [DESIGN.md](DESIGN.md).

---

## 📜 License

MIT License.
