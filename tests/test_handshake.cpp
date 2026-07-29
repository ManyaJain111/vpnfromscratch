// test_handshake.cpp — Noise_IK loopback handshake test
// Runs both sides in-process to verify that:
//   1. msg1 / msg2 exchange completes without error
//   2. Initiator's send_key == Responder's recv_key  (and vice versa)
//   3. An encrypted message from initiator decrypts correctly on responder
//   4. A second handshake produces different keys (fresh ephemeral keys)

#include "handshake.h"
#include "crypto.h"
#include "common.h"
#include <cstdio>
#include <cstring>

static int passed = 0, failed = 0;
#define EXPECT(cond, msg) do { \
    if (cond) { printf("  PASS: %s\n", msg); passed++; } \
    else       { printf("  FAIL: %s\n", msg); failed++; } \
} while(0)

struct Keypair { uint8_t priv[PRIVKEY_SIZE], pub[PUBKEY_SIZE]; };

static bool gen(Keypair &kp) { return x25519_keygen(kp.priv, kp.pub); }

// One complete Noise_IK exchange, returns true and fills keys on success
static bool do_handshake(const Keypair &server, const Keypair &client,
                          uint8_t i_send[KEY_SIZE], uint8_t i_recv[KEY_SIZE],
                          uint8_t r_send[KEY_SIZE], uint8_t r_recv[KEY_SIZE]) {
    HandshakeState ini = {}, res = {};
    hs_init_initiator(ini, client.priv, client.pub, server.pub, nullptr, 0);
    hs_init_responder(res, server.priv, server.pub, nullptr, 0);

    // Initiator writes msg1
    uint8_t msg1[256]; int msg1_len = hs_write_msg1(ini, msg1, sizeof(msg1));
    if (msg1_len < 0) return false;

    // Responder reads msg1
    if (hs_read_msg1(res, msg1, (size_t)msg1_len) != 0) return false;

    // Responder writes msg2
    uint8_t msg2[256]; int msg2_len = hs_write_msg2(res, msg2, sizeof(msg2));
    if (msg2_len < 0) return false;

    // Initiator reads msg2
    if (hs_read_msg2(ini, msg2, (size_t)msg2_len) != 0) return false;

    hs_get_traffic_keys(ini, i_send, i_recv);
    hs_get_traffic_keys(res, r_send, r_recv);
    return true;
}

static void test_key_agreement() {
    printf("\n[test_key_agreement]\n");
    Keypair server, client;
    EXPECT(gen(server), "server keygen");
    EXPECT(gen(client), "client keygen");

    uint8_t i_send[KEY_SIZE], i_recv[KEY_SIZE];
    uint8_t r_send[KEY_SIZE], r_recv[KEY_SIZE];
    EXPECT(do_handshake(server, client, i_send, i_recv, r_send, r_recv),
           "handshake completes without error");

    // Cross-check: initiator's send key must equal responder's recv key
    EXPECT(memcmp(i_send, r_recv, KEY_SIZE) == 0,
           "initiator send_key == responder recv_key");
    EXPECT(memcmp(i_recv, r_send, KEY_SIZE) == 0,
           "initiator recv_key == responder send_key");
    EXPECT(memcmp(i_send, i_recv, KEY_SIZE) != 0,
           "send and recv keys are different");
}

static void test_data_flow() {
    printf("\n[test_data_flow]\n");
    Keypair server, client;
    gen(server); gen(client);

    uint8_t i_send[KEY_SIZE], i_recv[KEY_SIZE];
    uint8_t r_send[KEY_SIZE], r_recv[KEY_SIZE];
    do_handshake(server, client, i_send, i_recv, r_send, r_recv);

    // Encrypt from initiator
    const char *msg = "hello from initiator";
    uint8_t ct[256]; size_t ct_len = 0;
    EXPECT(aead_encrypt(i_send, 0, nullptr, 0,
                        (const uint8_t *)msg, strlen(msg),
                        ct, &ct_len),
           "initiator encrypts");

    // Decrypt on responder side
    uint8_t plain[256]; size_t plain_len = 0;
    EXPECT(aead_decrypt(r_recv, 0, nullptr, 0,
                        ct, ct_len, plain, &plain_len),
           "responder decrypts");
    EXPECT(plain_len == strlen(msg) && memcmp(plain, msg, plain_len) == 0,
           "decrypted content matches");
}

static void test_key_freshness() {
    printf("\n[test_key_freshness]\n");
    Keypair server, client;
    gen(server); gen(client);

    uint8_t i_send1[KEY_SIZE], i_recv1[KEY_SIZE], r_send1[KEY_SIZE], r_recv1[KEY_SIZE];
    uint8_t i_send2[KEY_SIZE], i_recv2[KEY_SIZE], r_send2[KEY_SIZE], r_recv2[KEY_SIZE];

    do_handshake(server, client, i_send1, i_recv1, r_send1, r_recv1);
    do_handshake(server, client, i_send2, i_recv2, r_send2, r_recv2);

    // Different ephemeral keys each time means different traffic keys
    EXPECT(memcmp(i_send1, i_send2, KEY_SIZE) != 0,
           "successive handshakes produce different session keys");
}

static void test_wrong_server_key() {
    printf("\n[test_wrong_server_key]\n");
    Keypair server, client, wrong;
    gen(server); gen(client); gen(wrong);

    HandshakeState ini = {}, res = {};
    // Client uses wrong server pubkey → handshake should fail on responder
    hs_init_initiator(ini, client.priv, client.pub, wrong.pub, nullptr, 0);
    hs_init_responder(res, server.priv, server.pub, nullptr, 0);

    uint8_t msg1[256]; int n = hs_write_msg1(ini, msg1, sizeof(msg1));
    EXPECT(n > 0, "msg1 written (initiator doesn't know it's wrong yet)");
    // Responder will decrypt the 'es' DH with its own key — the decryption of
    // enc(s_pub) will authenticate against the wrong chaining key and fail.
    int rc = hs_read_msg1(res, msg1, (size_t)n);
    EXPECT(rc != 0, "responder rejects msg1 encrypted for wrong server key");
}

int main() {
    printf("=== test_handshake ===\n");
    test_key_agreement();
    test_data_flow();
    test_key_freshness();
    test_wrong_server_key();
    printf("\nResults: %d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
