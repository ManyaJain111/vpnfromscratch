// crypto.h — ChaCha20-Poly1305 AEAD wrappers for data packets
//
// Why ChaCha20-Poly1305 instead of AES-GCM?
//   • No timing side-channel from AES cache collisions on systems without AES-NI.
//   • 16-byte Poly1305 tag gives integrity + authenticity; replaces the old
//     AES-CBC-only design that had zero tamper detection.
//   • Nonce is derived from the sequence number — never reused per session key.
//
// This module wraps OpenSSL's EVP_AEAD interface. All primitives come from
// the system's OpenSSL installation; no hand-rolled crypto anywhere.

#pragma once
#include <cstddef>
#include <cstdint>

// Encrypt plaintext with ChaCha20-Poly1305 (IETF, 12-byte nonce).
//
// key[32]  : 256-bit session key derived from the Noise handshake
// seq      : send sequence number (used to build the 12-byte nonce)
// aad/aadlen: additional authenticated data (e.g. packet header bytes)
// plain/plen: plaintext buffer and length
// out      : output buffer, must be at least (plen + 16) bytes
// outlen   : set to (plen + 16) on success
//
// Returns true on success.
bool aead_encrypt(const uint8_t key[32], uint64_t seq,
                  const uint8_t *aad, size_t aadlen,
                  const uint8_t *plain, size_t plen,
                  uint8_t *out, size_t *outlen);

// Decrypt and authenticate a ChaCha20-Poly1305 ciphertext.
//
// Returns false (and logs a warning) if the Poly1305 tag does not match.
// A false return means the packet must be dropped — it may be replayed,
// forged, or corrupted.
bool aead_decrypt(const uint8_t key[32], uint64_t seq,
                  const uint8_t *aad, size_t aadlen,
                  const uint8_t *cipher, size_t clen,
                  uint8_t *out, size_t *outlen);
