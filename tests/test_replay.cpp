// test_replay.cpp — Unit tests for the RFC 4303 sliding-window replay check
// Returns 0 on all-pass, 1 on any failure.

#include "session.h"
#include <cstdio>

static int passed = 0, failed = 0;
#define EXPECT(cond, msg) do { \
    if (cond) { printf("  PASS: %s\n", msg); passed++; } \
    else       { printf("  FAIL: %s\n", msg); failed++; } \
} while(0)

// ── Test 1: first packet always accepted ────────────────────────────────────
static void test_first_packet() {
    printf("\n[test_first_packet]\n");
    ReplayWindow w;
    EXPECT(w.check(0),  "seq=0 accepted (first ever)");
    EXPECT(w.check(100),"seq=100 accepted (first ever, window not initialized)");
}

// ── Test 2: normal in-order sequence ────────────────────────────────────────
static void test_in_order() {
    printf("\n[test_in_order]\n");
    ReplayWindow w;
    for (uint64_t i = 0; i < 10; i++) {
        EXPECT(w.check(i), "in-order seq accepted");
        w.mark(i);
    }
}

// ── Test 3: duplicate rejection ──────────────────────────────────────────────
static void test_duplicate() {
    printf("\n[test_duplicate]\n");
    ReplayWindow w;
    w.check(5); w.mark(5);
    EXPECT(!w.check(5), "duplicate seq=5 rejected");
    w.check(6); w.mark(6);
    EXPECT(!w.check(5), "seq=5 still rejected after seq=6 arrives");
    EXPECT(!w.check(6), "duplicate seq=6 rejected");
}

// ── Test 4: out-of-window (too old) rejection ────────────────────────────────
static void test_too_old() {
    printf("\n[test_too_old]\n");
    ReplayWindow w;
    // Accept seq 100 to set max
    w.check(100); w.mark(100);
    // seq 36 is 64 behind max → just outside window
    EXPECT(!w.check(36), "seq=36 (100-64) rejected as too old");
    // seq 37 is 63 behind max → just inside window
    EXPECT(w.check(37),  "seq=37 (100-63) accepted (in window)");
}

// ── Test 5: out-of-order within window ──────────────────────────────────────
static void test_out_of_order() {
    printf("\n[test_out_of_order]\n");
    ReplayWindow w;
    // Receive 10, then 8 (reordered)
    w.check(10); w.mark(10);
    EXPECT(w.check(8),  "seq=8 accepted (within window, not yet seen)");
    w.mark(8);
    EXPECT(!w.check(8), "seq=8 rejected after being marked");
    // 9 still unseen
    EXPECT(w.check(9),  "seq=9 accepted (within window, not yet seen)");
}

// ── Test 6: window slides correctly ─────────────────────────────────────────
static void test_window_slide() {
    printf("\n[test_window_slide]\n");
    ReplayWindow w;
    // Mark 0..63
    for (uint64_t i = 0; i <= 63; i++) { w.check(i); w.mark(i); }
    // 0 should now be outside the window when we advance past 64
    w.check(64); w.mark(64);
    EXPECT(!w.check(0), "seq=0 rejected after window slides past it");
    EXPECT(!w.check(1), "seq=1 rejected after window slides past it");
    EXPECT(w.check(65), "seq=65 (new high) accepted");
}

// ── Test 7: large jump forward ────────────────────────────────────────────────
static void test_large_jump() {
    printf("\n[test_large_jump]\n");
    ReplayWindow w;
    w.check(1000); w.mark(1000);
    // Jump forward by 200 — everything before 1000 now outside window
    EXPECT(w.check(1200), "large forward jump accepted");
    w.mark(1200);
    EXPECT(!w.check(999), "seq=999 rejected (way outside window)");
    EXPECT(!w.check(1000),"seq=1000 rejected (duplicate)");
    EXPECT(w.check(1137), "seq in new window accepted");
}

int main() {
    printf("=== test_replay ===\n");
    test_first_packet();
    test_in_order();
    test_duplicate();
    test_too_old();
    test_out_of_order();
    test_window_slide();
    test_large_jump();
    printf("\nResults: %d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
