# DESIGN.md — Security Analysis and Architecture Documentation

## What This Is

A learning/portfolio VPN implementation in C++ that demonstrates the core
cryptographic and networking concepts behind WireGuard, written to be
*readable* and *explainable* rather than production-ready.

---

## Architecture Overview

```
Client                               Server
──────                               ──────
TUN (tun1) ←──── kernel ────→        TUN (tun0) ←──── kernel ────→ Internet
     │                                    │
     │  [Noise_IK handshake]              │
     │ ─────────────────────────────────► │  Assigns virtual IP (10.8.0.x)
     │ ◄───────────────────────────────── │  Derives session keys
     │                                    │
     │  [ChaCha20-Poly1305 UDP packets]   │
     │ ─────────────────────────────────► │  Decrypt → write TUN → kernel routes
     │ ◄───────────────────────────────── │  Read TUN → encrypt → sendto client
```

**Module layout:**

| File | Responsibility |
|---|---|
| `tun.cpp` | `ioctl(TUNSETIFF)` TUN allocation, `ip addr`/`ip link` helpers |
| `crypto.cpp` | ChaCha20-Poly1305 AEAD wrappers (OpenSSL EVP) |
| `handshake.cpp` | Noise_IK_25519_ChaChaPoly_SHA256 state machine |
| `session.cpp` | Per-peer state, RFC 4303 replay window, IP pool |
| `server.cpp` | Multi-peer `epoll` event loop |
| `client.cpp` | Client event loop with rekeying and reconnection |

---

## Cryptographic Design

### Key Exchange: Noise_IK Pattern

We use **Noise_IK_25519_ChaChaPoly_SHA256** — the same handshake *family*
as WireGuard (WireGuard adds a PSK layer on top, which we omit).

```
← s                        (server's static pubkey distributed out-of-band)
→ e, es, s, ss             (HandshakeInit, client → server)
← e, ee, se                (HandshakeResp, server → client)
```

Each arrow is:
- **e**: A fresh Curve25519 ephemeral public key
- **es**: DH(ephemeral, static) mixed into the chaining key via HKDF
- **ss**: DH(static, static) mixed in — binds the handshake to both identities
- **ee**: DH(ephemeral, ephemeral) — provides forward secrecy

All DH outputs feed into a **HKDF-SHA256** chain. EncryptAndHash wraps each
field in ChaCha20-Poly1305 once a key is available, binding it to the running
handshake hash `h` as AAD.

After the exchange, `Split()` runs one final HKDF to derive two independent
32-byte traffic keys — one per direction.

### Data Encryption: ChaCha20-Poly1305 (IETF)

Wire format per UDP datagram:
```
[1B type=0x03][4B session_id][8B seq][ ciphertext ][ 16B Poly1305 tag ]
```

- **Nonce**: `[4 zero bytes][8-byte big-endian seq]` — deterministic, never reused
- **AAD**: The 13-byte header (type + session_id + seq) is authenticated but
  not encrypted, preventing header tampering without decryption
- **Tag**: 16-byte Poly1305 MAC — any single-bit change to the ciphertext or
  header causes tag verification to fail

### Replay Protection

RFC 4303 §3.4.3 sliding window (64-bit bitmask):
- Accepts seq if `max_seq - 64 < seq ≤ max_seq` and bit not set
- Accepts seq if `seq > max_seq` (new high watermark, slides window)
- Rejects seq ≤ `max_seq - 64` unconditionally (too old)
- Rejects already-set bits (duplicate)

The replay check runs **before** AEAD decryption to prevent the receiver
from being used as a decryption oracle (though AEAD tags already prevent
meaningful oracle attacks).

### Rekeying

Session keys are replaced when either:
- `pkts_sent ≥ 2^30` (approximately 1 billion packets), or
- `time() - established_at ≥ 180 seconds`

The client triggers a fresh Noise_IK handshake on the next TUN read. The
server accepts the new handshake atomically, replacing the session state
for that peer's static public key.

---

## Security Properties vs. WireGuard / OpenVPN

### ✅ What This Implementation Provides

| Property | Provided? | Notes |
|---|---|---|
| Confidentiality | ✅ | ChaCha20-Poly1305 per packet |
| Integrity / tamper detection | ✅ | Poly1305 tag, authenticated with AAD |
| Mutual authentication | ✅ | Noise_IK: both static keys used in DH |
| Forward secrecy | ✅ | Ephemeral DH (ee) in the handshake |
| Identity hiding (client) | ✅ | Client's static key encrypted in msg1 |
| Replay protection | ✅ | RFC 4303 sliding window (64-packet) |
| Nonce reuse prevention | ✅ | Strictly monotonic seq per session key |
| Multi-client support | ✅ | Per-peer session table keyed by pubkey |
| Roaming / IP changes | ✅ | Silent peer_addr update on new src IP |
| Automatic rekeying | ✅ | Packet count + time thresholds |

### ❌ Known Limitations vs. WireGuard

| Limitation | WireGuard's approach | This implementation |
|---|---|---|
| **DoS / amplification resistance** | Cookie mechanism (WG §6.7): server demands a signed cookie before responding to handshakes from unknown IPs, preventing spoofed-source flood | **Not implemented.** A spoofed-source flood can exhaust the server's IP pool with incomplete handshakes. |
| **Pre-shared key (PSK) layer** | Optional PSK mixed into HKDF for post-quantum resistance | **Not implemented.** No quantum resistance. |
| **Handshake rate limiting** | WireGuard limits handshake initiation attempts per IP | **Not implemented.** |
| **Silent peer discovery** | WireGuard peers send data; server discovers them without an explicit "add peer" step | This requires peers to be pre-configured with matching keypairs. |
| **Kernel integration** | WireGuard runs in-kernel (Linux 5.6+); minimal copies, high throughput | User-space only — extra copy between kernel and process on every packet. |
| **IPv6** | Full dual-stack | IPv4 only in current implementation. |
| **Multi-path** | Not in WireGuard either | N/A |

### ❌ Known Limitations vs. OpenVPN

| Limitation | OpenVPN | This implementation |
|---|---|---|
| **Certificate authority** | Full PKI / X.509 certificate chain; CRL support | No CA; trust is established by pre-distributing public keys (simpler but no revocation) |
| **Certificate revocation** | CRL / OCSP | **Not implemented.** A compromised peer's static key must be manually removed from each server's accepted-key list. |
| **TLS record layer** | OpenVPN uses TLS 1.3 for the control channel; very battle-tested | Custom Noise implementation (correct but less audited) |

### 🔍 What a Security Review Would Flag

1. **No DoS cookie mechanism** — the most important missing piece.
2. **`system()` calls in `tun.cpp`** — spawns a shell; acceptable for a
   development/portfolio tool but should use netlink directly in production.
3. **Key files stored as plaintext hex** — in production, use an HSM or at
   minimum encrypt the private key at rest.
4. **No certificate pinning or revocation** — once a static keypair is
   distributed, it is trusted forever.
5. **Single-threaded server** — the `epoll` loop handles everything serially;
   a slow crypto operation blocks all other peers. WireGuard uses per-CPU
   work queues.

---

## Building

```bash
# Install dependency (Ubuntu/Debian)
sudo apt install libssl-dev cmake build-essential

cd /path/to/Vpn-main
mkdir build && cd build
cmake ..
make -j$(nproc)

# Generate keypairs
./keygen server    # → server_private.key, server_public.key
./keygen client    # → client_private.key, client_public.key

# Run unit tests
ctest --output-on-failure
```

## Running

```bash
# Terminal 1 — server (needs root for TUN)
sudo ./scripts/setup_server.sh tun0 eth0
sudo ./build/server --priv server_private.key --pub server_public.key

# Terminal 2 — client (needs root for TUN)
sudo ./scripts/setup_client.sh <SERVER_PUBLIC_IP>
sudo ./build/client --server <SERVER_PUBLIC_IP> \
                    --srvpub server_public.key   \
                    --priv client_private.key    \
                    --pub  client_public.key

# Verify
ping 10.8.0.1             # ICMP through tunnel
curl https://ifconfig.me  # Should show server's IP (via NAT)
sudo tcpdump -i eth0 udp port 5555  # Only encrypted UDP visible on wire
```

---

## References

- [Noise Protocol Framework Specification](https://noiseprotocol.org/noise.html)
- [WireGuard Whitepaper](https://www.wireguard.com/papers/wireguard.pdf)
- [RFC 4303 — IP Encapsulating Security Payload (ESP)](https://datatracker.ietf.org/doc/html/rfc4303) — §3.4.3 replay window
- [OpenSSL EVP AEAD documentation](https://docs.openssl.org/master/man3/EVP_EncryptInit/)
