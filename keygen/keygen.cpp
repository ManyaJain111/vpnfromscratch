// keygen.cpp — Curve25519 keypair generator
// Usage: ./keygen <name>
//   Writes <name>_private.key and <name>_public.key (hex, one line each)
#include "handshake.h"
#include <cstdio>
#include <cstring>

int main(int argc, char **argv) {
    const char *name = (argc > 1) ? argv[1] : "peer";

    uint8_t priv[PRIVKEY_SIZE], pub[PUBKEY_SIZE];
    if (!x25519_keygen(priv, pub)) {
        fprintf(stderr, "keygen: key generation failed\n"); return 1;
    }

    char priv_path[256], pub_path[256];
    snprintf(priv_path, sizeof(priv_path), "%s_private.key", name);
    snprintf(pub_path,  sizeof(pub_path),  "%s_public.key",  name);

    auto write_hex = [](const char *path, const uint8_t *key, size_t len) {
        FILE *f = fopen(path, "w");
        if (!f) { perror(path); return false; }
        for (size_t i = 0; i < len; i++) fprintf(f, "%02x", key[i]);
        fprintf(f, "\n");
        fclose(f);
        return true;
    };

    if (!write_hex(priv_path, priv, PRIVKEY_SIZE) ||
        !write_hex(pub_path,  pub,  PUBKEY_SIZE)) return 1;

    printf("Private key: %s\n", priv_path);
    printf("Public  key: %s\n", pub_path);
    printf("Public  hex: ");
    for (size_t i = 0; i < PUBKEY_SIZE; i++) printf("%02x", pub[i]);
    printf("\n");
    return 0;
}
