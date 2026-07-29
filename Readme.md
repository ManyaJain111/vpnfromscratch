# Noise-Based UDP VPN in C++

A lightweight VPN written in **C++17** for Linux using **TUN devices**, **UDP sockets**, the **Noise IK** handshake, and **ChaCha20-Poly1305** encryption. The project demonstrates how modern VPNs such as WireGuard are built using secure, efficient networking principles.

---

## Features

* **UDP-based transport** for low latency and to avoid TCP-over-TCP issues
* **Noise IK handshake** for mutual authentication and forward secrecy
* **ChaCha20-Poly1305** authenticated encryption for every packet
* **Replay protection** using a sliding window
* **Multi-client support** with an `epoll`-based server
* **Automatic rekeying** after time or packet limits
* **Scripts** for configuring TUN interfaces, routing, and NAT

---

## Project Structure

```text
Vpn-main/
├── include/          # Headers
├── src/              # Client, server, crypto, handshake, TUN
├── keygen/           # Curve25519 key generation
├── tests/            # Unit tests
├── scripts/          # Network setup scripts
├── DESIGN.md         # Design and security notes
├── CMakeLists.txt
└── Makefile
```

---

## Requirements

### Ubuntu / Debian

```bash
sudo apt update
sudo apt install -y build-essential cmake libssl-dev
```

### Fedora / RHEL

```bash
sudo dnf install -y gcc-c++ cmake openssl-devel
```

---

## Build

### Using CMake

```bash
mkdir build
cd build

cmake ..
make -j$(nproc)

ctest --output-on-failure
```

### Using Make

```bash
make -j$(nproc)
make tests
```

---

## Running the VPN

### 1. Generate Keys

```bash
./build/keygen server
./build/keygen client
```

This creates the server and client Curve25519 key pairs.

### 2. Start the Server

```bash
sudo ./scripts/setup_server.sh tun0

sudo ./build/server \
    --priv server_private.key \
    --pub server_public.key
```

### 3. Start the Client

```bash
sudo ./scripts/setup_client.sh 127.0.0.1 tun1 10.8.0.2

sudo ./build/client \
    --server 127.0.0.1 \
    --srvpub server_public.key \
    --priv client_private.key \
    --pub client_public.key
```

### 4. Test the Tunnel

```bash
ping 10.8.0.1
```

---

## Design

The implementation uses:

* **TUN devices** for virtual networking
* **UDP sockets** for transport
* **Noise IK** for secure key exchange
* **ChaCha20-Poly1305** for authenticated encryption
* **Replay protection** to reject duplicate packets
* **Automatic session rekeying** for long-lived connections

Additional implementation details are available in `DESIGN.md`.

---

## License

MIT License.
