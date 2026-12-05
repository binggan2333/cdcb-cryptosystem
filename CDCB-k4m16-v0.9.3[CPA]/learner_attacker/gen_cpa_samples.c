/* IND-CPA sample generator for the learner-distinguisher experiment.
 * Protocol of CDCB_preprint 6.2: master fixed, unique nonce per message,
 * b random per sample, 8-byte plaintext pair.
 * Output TSV: b<TAB><cipher hex 32 bytes = 64 chars>
 * STEP set via -DCDCB_CPA_CB_STEP_NIB=N at compile time.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "cdcb_k4m16_cpa.h"

static void print_hex(FILE *fp, const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) fprintf(fp, "%02x", buf[i]);
}

int main(int argc, char **argv) {
    const char *ptype = "normal";
    long n = 6000;
    const char *out = "samples.tsv";
    long mseed = 0;
    long nstart = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-p") && i + 1 < argc) ptype = argv[++i];
        else if (!strcmp(argv[i], "-n") && i + 1 < argc) n = atol(argv[++i]);
        else if (!strcmp(argv[i], "-o") && i + 1 < argc) out = argv[++i];
        else if (!strcmp(argv[i], "-M") && i + 1 < argc) mseed = atol(argv[++i]);
        else if (!strcmp(argv[i], "-N0") && i + 1 < argc) nstart = atol(argv[++i]);
    }

    uint8_t m0[8], m1[8];
    memset(m1, 0, 8);
    if (!strcmp(ptype, "extreme")) {
        /* extreme pair: all-zero vs all-FF (two extreme forms) */
        memset(m0, 0x00, 8);
        memset(m1, 0xFF, 8);
    } else {
        /* normal pair: 01 23 45 67 89 AB CD EF vs all-zero */
        uint8_t tmp[8] = {0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF};
        memcpy(m0, tmp, 8);
    }

    uint8_t master[32];
    for (int i = 0; i < 32; i++) master[i] = (uint8_t)(0x42 + i * 7 + mseed);
    uint16_t base[4] = {0x0001, 0x0003, 0x0007, 0x000F};

    cdcb_msg_ctx_t ctx;
    cdcb_msg_init(&ctx, master, base, 0);

    srand(20261205u);
    FILE *fp = fopen(out, "w");
    if (!fp) { fprintf(stderr, "cannot open %s\n", out); return 1; }

    uint8_t plain[8], cipher[8 * 4 + 8];
    size_t clen;
    for (long i = 0; i < n; i++) {
        int b = rand() & 1;
        memcpy(plain, b ? m1 : m0, 8);
        ctx.nonce = (uint64_t)(nstart + i);   /* unique nonce per message (6.2 protocol) */
        if (cdcb_msg_encrypt(&ctx, plain, 8, cipher, &clen) != 0) {
            fprintf(stderr, "encrypt failed at %ld\n", i);
            return 2;
        }
        fprintf(fp, "%d\t", b);
        print_hex(fp, cipher, clen);
        fputc('\n', fp);
    }
    fclose(fp);
    fprintf(stderr, "wrote %ld samples to %s (ptype=%s, step="
#ifdef CDCB_CPA_CB_STEP_NIB
            "%d"
#else
            "1"
#endif
            ")\n", n, out, ptype, CDCB_CPA_CB_STEP_NIB);
    return 0;
}
