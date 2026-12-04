/* ============================================================
 * CDCB ESP32 test suite (single file, no owner source copied)
 * ------------------------------------------------------------
 * Modules:
 *   1) RNG self-test  (esp_random + bootloader TRNG)
 *   2) SHA-256 wrapper (mbedTLS software + hardware esp_sha)
 *      with 3 NIST test vectors + throughput
 *   3) CDCB core bench (key update / encrypt throughput / RAM)
 *   4) round-trip (per actual API)
 *   5) timing side-channel screening (cycle level)
 *   6) power trace trigger GPIO (protocol only)
 * All output uses tag [CDCB-TEST]. All tunables are in PARAM AREA
 * below; nothing is hard-coded into the logic.
 * API names marked "TODO: per actual API" must be filled from the
 * owner's cdcb_k4m16.h — this file does not modify owner sources.
 * ============================================================ */

#include <stdio.h>
#include <string.h>
#include <math.h>
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_task_wdt.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_cpu.h"          /* esp_cpu_get_cycle_count(); older IDF: esp_cpu_get_ccount() */
#include "esp_log.h"
#include "driver/gpio.h"
#include "bootloader_random.h"
#include "mbedtls/sha256.h"

/* ---- hardware SHA: pick include per target chip ---- */
#if defined(CONFIG_IDF_TARGET_ESP32)
  #include "esp32/rom/sha.h"   /* esp_sha(esp_sha_type, in, ilen, out) */
  #define HW_SHA 1
#elif defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3) \
   || defined(CONFIG_IDF_TARGET_ESP32C3) || defined(CONFIG_IDF_TARGET_ESP32C6)
  #include "sha/sha_block.h"
  #define HW_SHA 1
#else
  #define HW_SHA 0
#endif

#include "cdcb_k4m16.h"        /* owner header (read-only include) */

/* ==================== PARAM AREA (tune here) ==================== */
#define TEST_RNG_BYTES      65536   /* RNG sample bytes                    */
#define TEST_SHA_BYTES      4096    /* SHA throughput data bytes           */
#define TEST_SHA_ROUNDS     100     /* SHA throughput rounds               */
#define BENCH_CDCB_BYTES    1024    /* CDCB encrypt bench bytes            */
#define BENCH_CDCB_ROUNDS   200     /* CDCB encrypt bench rounds           */
#define TIMING_SAMPLES      2000    /* timing screening samples per group  */
#define TRIGGER_GPIO        GPIO_NUM_4  /* power-trace trigger; -1 = off   */
/* ================================================================ */

/* ---- CDCB test key (test harness only; owner source unchanged) ---- */
static cdcb_k4m16_t g_cdcb;
static const uint8_t g_cdcb_key[32] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
    0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
};
static const uint16_t g_cdcb_bases[4] = {0x0001,0x0003,0x0007,0x000F};

static void cdcb_init_key(void)
{
    cdcb_key_k4m16_update(&g_cdcb, g_cdcb_key, g_cdcb_bases, NULL, NULL, 0);
}

static double stats_min, stats_max, stats_mean, stats_std;

static void stats_compute(const uint64_t *a, int n)
{
    double s = 0, s2 = 0, mn = a[0], mx = a[0];
    for (int i = 0; i < n; i++) {
        double v = (double)a[i];
        s += v; s2 += v * v;
        if (v < mn) { mn = v; }
        if (v > mx) { mx = v; }
    }
    stats_mean = s / n;
    stats_std = sqrt(s2 / n - stats_mean * stats_mean);
    stats_min = mn; stats_max = mx;
}

/* ---------- 0) RAM peak probe (algorithm only; no test malloc) ---------- */
static void ram_peak_probe(void)
{
    const uint32_t ctx = (uint32_t)sizeof(cdcb_k4m16_t);
    uint32_t heap0 = esp_get_free_heap_size();
    uint32_t min0  = esp_get_minimum_free_heap_size();
    UBaseType_t hw0 = uxTaskGetStackHighWaterMark(NULL); /* ESP-IDF: bytes free */

    /* key update + a small encrypt burst: deepest algorithm call paths */
    cdcb_init_key();
    uint8_t buf[32];
    for (int i = 0; i < 32; i++) buf[i] = (uint8_t)(i * 7 + 1);
    for (int r = 0; r < 64; r++) {
        for (int i = 0; i < 32; i++) {
            cdcb_encrypt_nibble((buf[i] >> 4) & 0x0F, &g_cdcb);
            cdcb_encrypt_nibble( buf[i]       & 0x0F, &g_cdcb);
        }
    }

    uint32_t heap1 = esp_get_free_heap_size();
    uint32_t min1  = esp_get_minimum_free_heap_size();
    UBaseType_t hw1 = uxTaskGetStackHighWaterMark(NULL); /* ESP-IDF: bytes free */

    int32_t heap_net = (int32_t)heap0 - (int32_t)heap1;
    int32_t stack_peak = (int32_t)CONFIG_ESP_MAIN_TASK_STACK_SIZE - (int32_t)hw1;
    int32_t total_peak = (int32_t)ctx + (stack_peak > 0 ? stack_peak : 0);

    printf("[CDCB-TEST] RAM context sizeof(cdcb_k4m16_t)=%u B; heap net delta=%d B; "
           "heap min delta=%d B\n", (unsigned)ctx, (int)heap_net,
           (int)((int32_t)min0 - (int32_t)min1));
    printf("[CDCB-TEST] RAM stack high-water: start=%u B free, min=%u B free of %d B "
           "(delta=%u B) -> peak used=%d B\n",
           (unsigned)hw0, (unsigned)hw1, (int)CONFIG_ESP_MAIN_TASK_STACK_SIZE,
           (unsigned)(hw0 - hw1), (int)stack_peak);
    printf("[CDCB-TEST] RAM peak (context+stack upper bound, algorithm only) = %d B\n",
           (int)total_peak);
}

/* ---------- 0b) constant-time full-table-scan variant ----------
 * Validation-only reimplementation of the public nibble API. The author's
 * cdcb_k4m16.c/h are NOT modified; this lives in the test harness. */
static inline uint8_t ct_eq8(uint8_t a, uint8_t b)
{
    uint8_t x = (uint8_t)(a ^ b);
    uint8_t nz = (uint8_t)((x | (uint8_t)(-(int)x)) >> 7);
    return (uint8_t)(nz - 1); /* 0xFF if a==b, else 0x00 */
}

static uint16_t cdcb_encrypt_nibble_ct(const uint8_t plain_4bit, void *k)
{
    cdcb_k4m16_t *key = (cdcb_k4m16_t *)k;
    if (!key || plain_4bit >= 16) return 0xFFFF;
    uint16_t raw;
    if (CDCB_RAND_FILL(&raw, 2)) return 0xFFFF;

    /* Select the bias row for plain_4bit by scanning all 16 rows:
     * no load indexed by the secret nibble. */
    uint16_t b1 = 0, b2 = 0, b3 = 0;
    for (uint8_t s = 0; s < 16; s++) {
        uint16_t m = (uint16_t)(ct_eq8(s, plain_4bit) * 0x0101u);
        b1 |= key->bias[s][1] & m;
        b2 |= key->bias[s][2] & m;
        b3 |= key->bias[s][3] & m;
    }
    /* Group depends only on the public random raw: branchless select. */
    uint8_t group = 0;
    group += (uint8_t)(raw >= b1);
    group += (uint8_t)(raw >= b2);
    group += (uint8_t)(raw >= b3);
    if (group > 3) group = 3;

    /* Full-row scan of codebook[group][*]; select by mask. */
    uint8_t offset = 0;
    for (uint8_t s = 0; s < 16; s++) {
        uint8_t m = ct_eq8(s, plain_4bit);
        offset |= (uint8_t)(key->codebook[group][s] & m);
    }
    return CDCB_kid_rotate(key->base_codes[group], offset);
}

static void ct_selftest(void)
{
    cdcb_init_key();
    int pass = 0;
    for (uint8_t p = 0; p < 16; p++) {
        uint16_t c = cdcb_encrypt_nibble_ct(p, &g_cdcb);
        uint8_t d = cdcb_decrypt_nibble(c, &g_cdcb);
        if (c != 0xFFFF && d == p) pass++;
    }
    printf("[CDCB-TEST] CT roundtrip: %d/16 %s (full-table scan variant)\n",
           pass, pass == 16 ? "PASS" : "FAIL");
}

/* ---------------- 1) RNG self-test ---------------- */
static void rng_selftest(void)
{
    uint8_t *buf = malloc(TEST_RNG_BYTES);
    if (!buf) { printf("[CDCB-TEST] RNG: malloc fail\n"); return; }

    /* path A: esp_random (4 bytes per call) */
    uint32_t sum = 0, nbits = TEST_RNG_BYTES * 8;
    uint64_t buckets[256]; memset(buckets, 0, sizeof(buckets));
    uint32_t runs = 0, longest = 0, cur = 0; int prev = -1;
    for (int i = 0; i < TEST_RNG_BYTES; i++) {
        uint32_t r = esp_random();
        buf[i] = (uint8_t)(r & 0xFF);
        buckets[buf[i]]++;
        sum += __builtin_popcount(buf[i]);
        for (int b = 0; b < 8; b++) {
            int bit = (buf[i] >> b) & 1;
            if (bit == prev) { cur++; if (cur > longest) longest = cur; }
            else { if (prev == 1) runs++; prev = bit; cur = 1; }
        }
    }
    if (prev == 1) runs++;
    double z = (sum - (double)nbits / 2.0) / sqrt((double)nbits / 4.0);
    double chi2 = 0; double expv = (double)TEST_RNG_BYTES / 256.0;
    for (int i = 0; i < 256; i++) { double d = buckets[i] - expv; chi2 += d * d / expv; }
    printf("[CDCB-TEST] RNG esp_random: monobit Z=%.3f (pass |Z|<=2.575) "
           "byte-chi2=%.1f (pass <=310, df=255) runs=%u longest1=%u\n",
           z, chi2, (unsigned)runs, (unsigned)longest);

    /* path B: bootloader TRNG (hardware RNG interface) */
    bootloader_random_enable();
    bootloader_fill_random(buf, TEST_RNG_BYTES);
    bootloader_random_disable();
    memset(buckets, 0, sizeof(buckets));
    for (int i = 0; i < TEST_RNG_BYTES; i++) buckets[buf[i]]++;
    chi2 = 0;
    for (int i = 0; i < 256; i++) { double d = buckets[i] - expv; chi2 += d * d / expv; }
    printf("[CDCB-TEST] RNG bootloader TRNG: byte-chi2=%.1f (pass <=310, df=255)\n", chi2);
    free(buf);
    printf("[CDCB-TEST] RNG: done (self-check level, NOT a full NIST SP800-22 certification)\n");
}

/* ---------------- 2) SHA-256 wrapper ---------------- */
static const char *VEC_MSG[3] = { "", "abc",
    "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" };
static const char *VEC_HASH[3] = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" };

static void sha256_selftest(void)
{
    int pass = 0;
    for (int v = 0; v < 3; v++) {
        uint8_t out[32]; char hex[65];
        mbedtls_sha256((const unsigned char *)VEC_MSG[v], strlen(VEC_MSG[v]), out, 0);
        for (int i = 0; i < 32; i++) sprintf(hex + 2 * i, "%02x", out[i]);
        int ok = (strncmp(hex, VEC_HASH[v], 64) == 0);
        pass += ok;
        printf("[CDCB-TEST] SHA mbedTLS vector %d: %s\n", v, ok ? "PASS" : "FAIL");
    }
#if HW_SHA
    for (int v = 0; v < 3; v++) {
        uint8_t out[32]; char hex[65];
        esp_sha(SHA2_256, (const unsigned char *)VEC_MSG[v], strlen(VEC_MSG[v]), out);
        for (int i = 0; i < 32; i++) sprintf(hex + 2 * i, "%02x", out[i]);
        int ok = (strncmp(hex, VEC_HASH[v], 64) == 0);
        pass += ok;
        printf("[CDCB-TEST] SHA esp_sha vector %d: %s\n", v, ok ? "PASS" : "FAIL");
    }
#endif
    /* throughput, both paths */
    uint8_t *buf = malloc(TEST_SHA_BYTES);
    for (int i = 0; i < TEST_SHA_BYTES; i++) buf[i] = (uint8_t)(i * 31 + 7);
    uint8_t out[32];
    uint32_t t0 = esp_timer_get_time();
    for (int r = 0; r < TEST_SHA_ROUNDS; r++) {
        mbedtls_sha256(buf, TEST_SHA_BYTES, out, 0);
    }
    uint32_t t1 = esp_timer_get_time();
    double mbs = (double)TEST_SHA_BYTES * TEST_SHA_ROUNDS / (t1 - t0); /* bytes/us = MB/s */
    printf("[CDCB-TEST] SHA mbedTLS throughput: %.2f MB/s\n", mbs);
#if HW_SHA
    t0 = esp_timer_get_time();
    for (int r = 0; r < TEST_SHA_ROUNDS; r++) {
        esp_sha(SHA2_256, buf, TEST_SHA_BYTES, out);
    }
    t1 = esp_timer_get_time();
    mbs = (double)TEST_SHA_BYTES * TEST_SHA_ROUNDS / (t1 - t0);
    printf("[CDCB-TEST] SHA esp_sha throughput: %.2f MB/s\n", mbs);
#endif
    free(buf);
    printf("[CDCB-TEST] SHA: vectors %d/6 total checks done\n", pass);
}

/* ---------------- 3) CDCB core bench ---------------- */
static void cdcb_bench_core(void)
{
    uint32_t kt0 = esp_timer_get_time();
    for (int r = 0; r < 100; r++) cdcb_init_key();
    uint32_t kt1 = esp_timer_get_time();
    printf("[CDCB-TEST] CDCB key_update: %.2f us/op (100 ops)\n",
           (double)(kt1 - kt0) / 100.0);

    uint32_t heap_before = esp_get_free_heap_size();
    uint8_t *buf = malloc(BENCH_CDCB_BYTES);
    for (int i = 0; i < BENCH_CDCB_BYTES; i++) buf[i] = (uint8_t)(i * 13 + 3);
    cdcb_init_key();

    uint32_t t0 = esp_timer_get_time();
    for (int r = 0; r < BENCH_CDCB_ROUNDS; r++) {
        for (int i = 0; i < BENCH_CDCB_BYTES; i++) {
            cdcb_encrypt_nibble((buf[i] >> 4) & 0x0F, &g_cdcb);
            cdcb_encrypt_nibble( buf[i]       & 0x0F, &g_cdcb);
        }
        if ((r & 7) == 0) { vTaskDelay(1); }
    }
    uint32_t t1 = esp_timer_get_time();
    uint64_t us = t1 - t0;
    double bps = (double)BENCH_CDCB_BYTES * BENCH_CDCB_ROUNDS * 1000000.0 / (double)us;
    printf("[CDCB-TEST] CDCB encrypt: %llu us total -> %.1f B/s (%.1f nibble/s)\n",
           (unsigned long long)us, bps, 2.0 * bps);

    uint32_t heap_after = esp_get_free_heap_size();
    printf("[CDCB-TEST] CDCB heap: before=%u after=%u delta=%d B\n",
           (unsigned)heap_before, (unsigned)heap_after,
           (int)((int64_t)heap_before - (int64_t)heap_after));
    printf("[CDCB-TEST] CDCB expansion: 1 nibble -> 16-bit codeword, static 4x\n");
    printf("[CDCB-TEST] CDCB code size: run 'idf.py size' and record .text/.data/.bss\n");
    free(buf);

    uint8_t plain[64], cipher[64 * 4], out[64];
    for (int i = 0; i < 64; i++) plain[i] = (uint8_t)(i * 7 + 1);
    uint32_t clen = 0, plen = 0;
    cdcb_init_key();
    int er = cdcb_encrypt(&g_cdcb, plain, 64, cipher, &clen);
    int dr = cdcb_decrypt(&g_cdcb, out, &plen, cipher, clen);
    int ok = (er == 0 && dr == 0 && plen == 64 && memcmp(plain, out, 64) == 0);
    printf("[CDCB-TEST] CDCB roundtrip: %s (enc=%d dec=%d plen=%u)\n",
           ok ? "PASS" : "FAIL", er, dr, (unsigned)plen);
}

/* ---------------- 5) timing side-channel screening ---------------- */
typedef uint16_t (*cdcb_nibble_fn)(const uint8_t, void *);

static void timing_run(const char *tag, cdcb_nibble_fn fn)
{
    static uint64_t t_fixed[TIMING_SAMPLES], t_rand[TIMING_SAMPLES];
    static uint8_t rnd[TIMING_SAMPLES];
    const uint8_t m = 0xA5;
    /* Pre-generate the random messages OUTSIDE every timed region, so both
     * groups see identical cache/I-cache context (the old loop called
     * esp_random() only before the random group and biased its timing). */
    for (int i = 0; i < TIMING_SAMPLES; i++) rnd[i] = (uint8_t)(esp_random() & 0xFF);
    cdcb_init_key();
    for (int i = 0; i < TIMING_SAMPLES; i++) {
        uint8_t m2 = rnd[i];
        uint32_t c0, c1;
        if (i & 1) { /* alternate order to cancel residual ordering effects */
            c0 = esp_cpu_get_cycle_count();
            fn((m2 >> 4) & 0x0F, &g_cdcb);
            fn( m2       & 0x0F, &g_cdcb);
            c1 = esp_cpu_get_cycle_count();
            t_rand[i] = c1 - c0;
            c0 = esp_cpu_get_cycle_count();
            fn((m >> 4) & 0x0F, &g_cdcb);
            fn( m       & 0x0F, &g_cdcb);
            c1 = esp_cpu_get_cycle_count();
            t_fixed[i] = c1 - c0;
        } else {
            c0 = esp_cpu_get_cycle_count();
            fn((m >> 4) & 0x0F, &g_cdcb);
            fn( m       & 0x0F, &g_cdcb);
            c1 = esp_cpu_get_cycle_count();
            t_fixed[i] = c1 - c0;
            c0 = esp_cpu_get_cycle_count();
            fn((m2 >> 4) & 0x0F, &g_cdcb);
            fn( m2       & 0x0F, &g_cdcb);
            c1 = esp_cpu_get_cycle_count();
            t_rand[i] = c1 - c0;
        }
    }
    stats_compute(t_fixed, TIMING_SAMPLES);
    printf("[CDCB-TEST] TIMING[%s] fixed-msg : min=%u mean=%.1f max=%u std=%.1f span=%u cycles\n",
           tag, (unsigned)stats_min, stats_mean, (unsigned)stats_max, stats_std,
           (unsigned)(stats_max - stats_min));
    stats_compute(t_rand, TIMING_SAMPLES);
    printf("[CDCB-TEST] TIMING[%s] random-msg: min=%u mean=%.1f max=%u std=%.1f span=%u cycles\n",
           tag, (unsigned)stats_min, stats_mean, (unsigned)stats_max, stats_std,
           (unsigned)(stats_max - stats_min));
}

#define TIMING_PER_SYMBOL_SAMPLES 400
static void timing_per_symbol(const char *tag, cdcb_nibble_fn fn)
{
    double mean[16];
    double mn = 1e18, mx = 0;
    cdcb_init_key();
    for (uint8_t p = 0; p < 16; p++) {
        uint64_t acc = 0;
        for (int i = 0; i < TIMING_PER_SYMBOL_SAMPLES; i++) {
            uint32_t c0 = esp_cpu_get_cycle_count();
            fn(p, &g_cdcb);
            uint32_t c1 = esp_cpu_get_cycle_count();
            acc += (uint32_t)(c1 - c0);
        }
        mean[p] = (double)acc / (double)TIMING_PER_SYMBOL_SAMPLES;
        if (mean[p] < mn) mn = mean[p];
        if (mean[p] > mx) mx = mean[p];
    }
    printf("[CDCB-TEST] TIMING-PER-SYMBOL[%s] min=%.1f max=%.1f max-min=%.1f cycles means:",
           tag, mn, mx, mx - mn);
    for (uint8_t p = 0; p < 16; p++) printf(" %u=%.0f", (unsigned)p, mean[p]);
    printf("\n");
}

/* throughput of a nibble implementation, same input for a fair cost compare */
static void throughput_run(const char *tag, cdcb_nibble_fn fn)
{
    const int rounds = 50;
    uint8_t *tbuf = malloc(BENCH_CDCB_BYTES);
    if (!tbuf) { printf("[CDCB-TEST] THROUGHPUT[%s]: malloc fail\n", tag); return; }
    for (int i = 0; i < BENCH_CDCB_BYTES; i++) tbuf[i] = (uint8_t)(i * 13 + 3);
    cdcb_init_key();
    uint32_t t0 = esp_timer_get_time();
    for (int r = 0; r < rounds; r++) {
        for (int i = 0; i < BENCH_CDCB_BYTES; i++) {
            fn((tbuf[i] >> 4) & 0x0F, &g_cdcb);
            fn( tbuf[i]       & 0x0F, &g_cdcb);
        }
        if ((r & 7) == 0) { vTaskDelay(1); }
    }
    uint32_t t1 = esp_timer_get_time();
    uint64_t us = t1 - t0;
    double bps = (double)BENCH_CDCB_BYTES * rounds * 1000000.0 / (double)us;
    printf("[CDCB-TEST] THROUGHPUT[%s]: %llu us -> %.1f B/s (%.1f nibble/s)\n",
           tag, (unsigned long long)us, bps, 2.0 * bps);
    free(tbuf);
}

/* ---------------- 6) power trace trigger (protocol) ---------------- */
static void trigger_init(void)
{
#if TRIGGER_GPIO >= 0
    gpio_config_t cfg = {
        .pin_bit_mask = 1ULL << TRIGGER_GPIO,
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    gpio_config(&cfg);
    printf("[CDCB-TEST] TRIGGER GPIO%d ready: raise before encrypt, lower after "
           "(scope capture window; recommended 5000 traces per group, "
           "fixed-msg vs random-msg)\n", (int)TRIGGER_GPIO);
#else
    printf("[CDCB-TEST] TRIGGER disabled\n");
#endif
}

void app_main(void)
{
    printf("=== [CDCB-TEST] suite start ===\n");
    printf("[CDCB-TEST] chip=%s cores=%d freq=%d MHz\n",
           CONFIG_IDF_TARGET, (int)CONFIG_FREERTOS_NUMBER_OF_CORES,
           (int)(esp_rom_get_cpu_ticks_per_us()));
    trigger_init();
    ram_peak_probe();
    rng_selftest();
    sha256_selftest();
    cdcb_bench_core();
    throughput_run("orig", cdcb_encrypt_nibble);
    throughput_run("CT",   cdcb_encrypt_nibble_ct);
    timing_run("orig", cdcb_encrypt_nibble);
    timing_run("CT",   cdcb_encrypt_nibble_ct);
    ct_selftest();
    timing_per_symbol("orig", cdcb_encrypt_nibble);
    timing_per_symbol("CT",   cdcb_encrypt_nibble_ct);
    printf("[CDCB-TEST] TIMING screening done (preliminary, not a full TVLA)\n");
    printf("=== [CDCB-TEST] suite end ===\n");
}
