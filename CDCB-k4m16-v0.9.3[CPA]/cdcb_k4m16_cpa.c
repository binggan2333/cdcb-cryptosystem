#include "cdcb_k4m16_cpa.h"
#include "cdcb_k4m16.h"      // 复用基础版半字节加解密核心函数
#include <string.h>
#include <stdint.h>
#include <stddef.h>

/* ==================================================================
 * 【新增】逐半字节状态迭代函数
 * 完全复用第0组码本做非线性置换，零新增查找表
 * 8位状态，混合高低半字节，保证周期与非线性强度
 * ================================================================== */
static uint16_t cdcb_nibble_state_iter16(cdcb_msg_ctx_t *ctx,cdcb_k4m16_t *key, uint16_t *state)
{
    if (state == NULL)
    {
        uint8_t keymat[32];
        uint8_t buf[40];  /* master_key(32) + nonce_be(8) */

        memcpy(buf, ctx->master_key, 32);

        /* 显式大端，与密文帧头一致，避免跨平台字节序差异 */
        for (int i = 0; i < 8; i++)
            buf[32 + i] = (uint8_t)(ctx->nonce >> (56 - i * 8));

        cdcb_sha256(buf, sizeof(buf), keymat);

        /* 用两个字节拼 16 位，避免只取 1 字节导致高 8 位为 0 */
        return (uint16_t)(((uint16_t)keymat[0] << 8) | keymat[1]);
    }

    uint16_t s   = *state;
    uint8_t  g   = (uint8_t)((s >> 14) & 0x03);
    uint8_t  hi  = (uint8_t)((s >> 8) & 0xFF);
    uint8_t  lo  = (uint8_t)(s & 0xFF);

    uint8_t nhi = (uint8_t)((key->codebook[g][hi >> 4] << 4)
                          |  key->codebook[g][hi & 0x0F]);
    uint8_t nlo = (uint8_t)((key->codebook[g][lo >> 4] << 4)
                          |  key->codebook[g][lo & 0x0F]);

    nhi ^= lo;
    nlo ^= hi;

    uint16_t ns = (uint16_t)(((uint16_t)nhi << 8) | nlo);
    *state = ns;
    return ns;
}

/* ==================================================================
 * 内部辅助：用 master_key 和 nonce 派生临时码本 + 初始迭代状态
 * ================================================================== */
static void derive_temp_codebook(cdcb_k4m16_t *tmp_cb,
                                 cdcb_msg_ctx_t *ctx,
                                 const uint8_t *plaintext,
                                 const uint32_t plain_len) {
    // 1. SHA-256 派生 32 字节密钥材料
    if((ctx->counter++) % CDCB_CPA_CB_STEP_NIB != 0) return;  // 每隔若干半字节才派生一次，减少计算开销
    uint8_t keymat[32];
    uint8_t buf[48];  // master_key(32) + nonce(8) + counter(8)
    memcpy(buf, ctx->master_key, 32);
    /* ⚠️ 未做端序处理：nonce/counter 按主机字节序拼入 SHA-256 输入。
     *    加解密两端同平台时对称；跨端序平台（大端 CPU）会不同步。
     *    如需跨平台一致，请改为显式大端（参考 iter16 初始化段）。 */
    memcpy(buf + 32, &ctx->nonce, 8);
    memcpy(buf + 40, &ctx->counter, 8);  // counter 作为额外输入，保证每次派生不同
    cdcb_sha256(buf, sizeof(buf), keymat);

    // 2. 生成临时码本（复用基础版逻辑）
    cdcb_key_k4m16_update(tmp_cb, keymat, ctx->base_codes, ctx->knowledge, plaintext, plain_len);
}

/* ==================================================================
 * 公开接口实现
 * ================================================================== */
void cdcb_msg_init(cdcb_msg_ctx_t *ctx,
                   const uint8_t master_key[32],
                   const uint16_t base_codes[4],
                   uint64_t init_nonce) {
    memcpy(ctx->master_key, master_key, 32);
    memcpy(ctx->base_codes, base_codes, 4*sizeof(uint16_t));
    ctx->nonce = init_nonce;
    ctx->counter = 0;
    ctx->knowledge = NULL; // 默认无先验知识
}

/* ==================================================================
 * 加密：帧级nonce + 逐半字节动态偏移
 * 密文格式：[8字节nonce][密文体，每字节对应4字节密文]
 * ================================================================== */
int cdcb_msg_encrypt(cdcb_msg_ctx_t *ctx,
                     const uint8_t *plain, size_t plain_len,
                     uint8_t *cipher, size_t *cipher_len) {
    if (!ctx || !plain || !cipher || !cipher_len) return -1;

    // 1. 派生当前帧临时码本 + 初始迭代状态
    cdcb_k4m16_t tmp_cb;
    uint16_t iter_state = cdcb_nibble_state_iter16(ctx, &tmp_cb, NULL);

    //ctx->nonce需要用户严格维护，这里不做约定
    // 2. 写入帧头 nonce（大端，明文传输，标准做法）
    for (int i=0; i<8; i++)
        cipher[i] = (ctx->nonce >> (56 - i*8)) & 0xFF;
    ctx->counter=0; // 每次加密新帧，计数器重置

    uint8_t *ct_ptr = cipher + 8;

    // 3. 逐字节加密，每个半字节应用动态偏移 + 状态迭代
    for (size_t i=0; i<plain_len; i++) {
        uint8_t byte = plain[i];
        uint8_t high = (byte >> 4) & 0x0F;
        uint8_t low  = byte & 0x0F;

        // --- 处理高半字节 ---
        derive_temp_codebook(&tmp_cb, ctx, NULL, 0);
        if(CDCB_CPA_USE_ITER) {cdcb_nibble_state_iter16(ctx, &tmp_cb, &iter_state);}
        uint8_t delta = (uint8_t)((iter_state ^ (iter_state >> 4) ^ (iter_state >> 8) ^ (iter_state >> 12)) & 0x0F);
        uint8_t actual_high = (high + delta) & 0x0F;
        if(CDCB_CPA_FEED_PLAIN && ctx->knowledge) ctx->knowledge[actual_high]++; // 可选：将实际半字节反馈到知识概率区间
        uint16_t ct_high = cdcb_encrypt_nibble(actual_high, &tmp_cb);
        if (ct_high == 0xFFFF) return -1;

        // --- 处理低半字节 ---
        derive_temp_codebook(&tmp_cb, ctx, NULL, 0);
        if(CDCB_CPA_USE_ITER) {cdcb_nibble_state_iter16(ctx, &tmp_cb, &iter_state);}
        delta = (uint8_t)((iter_state ^ (iter_state >> 4) ^ (iter_state >> 8) ^ (iter_state >> 12)) & 0x0F);
        uint8_t actual_low = (low + delta) & 0x0F;
        if(CDCB_CPA_FEED_PLAIN && ctx->knowledge) ctx->knowledge[actual_low]++; // 可选：将实际半字节反馈到知识概率区间
        uint16_t ct_low = cdcb_encrypt_nibble(actual_low, &tmp_cb);
        if (ct_low == 0xFFFF) return -1;

        // 写入密文（主机字节序，与基础版格式保持一致）
        /* ⚠️ 未做端序处理：ct_high/ct_low 按主机字节序写入，跨端序平台密文格式不一致。 */
        memcpy(ct_ptr, &ct_high, 2);
        memcpy(ct_ptr + 2, &ct_low, 2);
        ct_ptr += 4;
    }

    *cipher_len = 8 + plain_len * 4;
    ctx->nonce++;   // 非易失性递增，下一帧使用新nonce
    return 0;
}

/* ==================================================================
 * 解密：与加密严格对称，逐半字节解偏移 + 同步迭代
 * ================================================================== */
int cdcb_msg_decrypt(cdcb_msg_ctx_t *ctx,
                     const uint8_t *cipher, size_t cipher_len,
                     uint8_t *plain, size_t *plain_len) {
    if (!ctx || !cipher || !plain || !plain_len || cipher_len < 8) return -1;
    if ((cipher_len - 8) % 4 != 0) return -1;  // 格式校验

    // 1. 提取 nonce，重建临时码本 + 初始状态
    uint64_t nonce = 0;
    for (int i=0; i<8; i++)
        nonce = (nonce << 8) | cipher[i];

    ctx->nonce = nonce;  // 同步 nonce
    ctx->counter = 0;   // 重置计数器
    //knowledge 需要外部自行判断

    cdcb_k4m16_t tmp_cb;
    uint16_t iter_state = cdcb_nibble_state_iter16(ctx, &tmp_cb, NULL);

    const uint8_t *ct_ptr = cipher + 8;
    size_t data_len = (cipher_len - 8) / 4;

    // 2. 逐字节解密，与加密严格同序迭代状态
    for (size_t i=0; i<data_len; i++) {
        uint16_t ct_high, ct_low;
        memcpy(&ct_high, ct_ptr, 2);
        memcpy(&ct_low, ct_ptr + 2, 2);
        ct_ptr += 4;

        // --- 解密高半字节 ---
        derive_temp_codebook(&tmp_cb, ctx, NULL, 0);
        if(CDCB_CPA_USE_ITER) {cdcb_nibble_state_iter16(ctx, &tmp_cb, &iter_state);}
        uint8_t delta = (uint8_t)((iter_state ^ (iter_state >> 4) ^ (iter_state >> 8) ^ (iter_state >> 12)) & 0x0F);
        uint8_t actual_high = cdcb_decrypt_nibble(ct_high, &tmp_cb);
        if (actual_high == 0xFF) return -1;
        if(CDCB_CPA_FEED_PLAIN && ctx->knowledge) ctx->knowledge[actual_high]++; // 可选：将实际半字节反馈到知识概率区间
        uint8_t high = (actual_high - delta + 16) & 0x0F;

        // --- 解密低半字节 ---
        derive_temp_codebook(&tmp_cb, ctx, NULL, 0);
        if(CDCB_CPA_USE_ITER) {cdcb_nibble_state_iter16(ctx, &tmp_cb, &iter_state);}
        delta = (uint8_t)((iter_state ^ (iter_state >> 4) ^ (iter_state >> 8) ^ (iter_state >> 12)) & 0x0F);
        uint8_t actual_low = cdcb_decrypt_nibble(ct_low, &tmp_cb);
        if (actual_low == 0xFF) return -1;
        if(CDCB_CPA_FEED_PLAIN && ctx->knowledge) ctx->knowledge[actual_low]++; // 可选：将实际半字节反馈到知识概率区间
        uint8_t low = (actual_low - delta + 16) & 0x0F;

        plain[i] = (high << 4) | low;
    }

    *plain_len = data_len;
    return 0;
}