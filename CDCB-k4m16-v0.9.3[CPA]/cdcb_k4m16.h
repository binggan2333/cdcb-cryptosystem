#ifndef __CDCB_K4M16_H
#define __CDCB_K4M16_H

#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>

#define CDCB_K4M16_KEY_LEN 32
#define CDCB_SAFE_KID_BITS 16
#define CDCB_SAFE_KID_NONE 0xFF
#define CDCB_SAFE_BASE_TYPE uint16_t

/* ========== 随机源：统一 fill 模式（0 = 成功） ========== */
#ifndef CDCB_RAND_FILL
#  if defined(CDCB_USE_MPT) || defined(MICRO_PARAM_TRANS_H)
#    include "mpt_utils.h"                       /* 双保险；有 guard 不会重复 */
#    define CDCB_RAND_FILL(buf, len)  MPT_Random((buf), (len), NULL, 0)

#  elif defined(_WIN32)
#    ifndef WIN32_LEAN_AND_MEAN
#      define WIN32_LEAN_AND_MEAN
#    endif
#    include <windows.h>
#    include <bcrypt.h>
#    define CDCB_RAND_FILL(buf, len)  BCryptGenRandom(NULL, (buf), (ULONG)(len), BCRYPT_USE_SYSTEM_PREFERRED_RNG)

#  elif defined(__APPLE__)
#    include <stdlib.h>                          /* arc4random_buf：macOS/iOS 自带 CSPRNG */
#    define CDCB_RAND_FILL(buf, len)  (arc4random_buf((buf), (len)),0)

#  elif defined(__linux__)                /*  POSIX */
#    include <sys/random.h>
#    include <sys/types.h>
#    define CDCB_RAND_FILL(buf, len)   ( (getrandom((buf),(uint32_t)(len),0) == (ssize_t)(len)) ? 0 : 1 )

#  else                                                        /*  兜底 */
#    warning "CDCB: no platform CSPRNG selected; using NON-cryptographic stub"
#    include <stdlib.h> 
static uint8_t cdcb_stub_fill(uint8_t *o, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) o[i] = (uint8_t)(rand() & 0xFF);
    return 0;
}
#    define CDCB_RAND_FILL(buf, len)  cdcb_stub_fill((buf), (len))
#  endif
#endif

/*
 * CDCB keymat 派生接口（确定性、任意长度、无偏）。
 *
 * - MPT 框架内（CDCB_USE_MPT / MICRO_PARAM_TRANS_H）：
 *   复用 MPT 通用工具层 MPT_Random 的“有种子”模式（SHA-256 扩展），
 *   平台迁移只改 MPT_Random，不在 CDCB 内直接依赖 mbedTLS。
 * - 独立环境：crypto-algorithms（公共领域）的 SHA-256 包装。
 *
 * 注意：两端（设备/PC）必须使用同一派生构造，否则 keymat 不一致。
 */

#if defined(CDCB_USE_MPT) || defined(MICRO_PARAM_TRANS_H)
    #include "mpt_utils.h"
    #define cdcb_sha256(data, len, out) \
        MPT_Random((out), 32, (const uint8_t *)(data), (len))
#else
    #include "crypto-algorithms/sha256.h"

static inline uint8_t cdcb_sha256_impl(const uint8_t *data, size_t len, uint8_t hash[32])
{
    static const uint8_t counter_be[4] = {0, 0, 0, 0};
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_update(&ctx, counter_be, sizeof(counter_be));
    sha256_final(&ctx, hash);
    return 0;
}
    #define cdcb_sha256(data, len, out)  cdcb_sha256_impl((data), (len), (out))
#endif

/**
 * @brief CDCB算法核心结构体（k=4组，m=16码字）
 */
typedef struct {
    uint8_t  cdcb_key[32];        // 32字节主密钥
    uint16_t key_total_len;        // 密钥长度固定32
    uint16_t base_codes[4];        // 4组基础基码
    uint8_t  k;                    // 分组数量 = 4
    uint8_t  m;                    // 单组码本长度 = 16
    uint16_t bias[16][4];           // 16个符号的4组概率区间
    uint8_t  codebook[4][16];      // 正向码本 4×16
    uint8_t  codebook_inv[4][16];  // 反向码本（加速解密）
} cdcb_k4m16_t;

/**
 * @brief CDCB密钥/码本/偏置更新函数
 * @param key 结构体指针（不能为空）
 * @param cdcb_key 32字节密钥，为NULL则不更新
 * @param kid 4组基码，为NULL则不更新
 * @param knowledge 16个符号先验概率，为NULL则不使用
 * @param plaintext 明文数据，用于统计概率
 * @param plain_len 明文长度
 * @return 0=成功，1=失败
 */
uint8_t cdcb_key_k4m16_update(cdcb_k4m16_t *key,
                            const uint8_t cdcb_key[32],
                            const uint16_t kid[4],
                            const uint32_t knowledge[16],
                            const uint8_t *plaintext,
                            const uint32_t plain_len);

/**
 * @brief 半字节加密（4bit → 16bit密文）
 * @param plain_4bit 4位明文
 * @param k 密钥结构体
 * @return 16位密文，0xFFFF=失败
 */
uint16_t cdcb_encrypt_nibble(const uint8_t plain_4bit, void *k);

/**
 * @brief 半字节解密（16bit → 4bit明文）
 * @param cipher 16位密文
 * @param k 密钥结构体
 * @return 4位明文，0xFF=失败
 */
uint8_t cdcb_decrypt_nibble(const uint16_t cipher, void *k);

/**
 * @brief 整字节批量加密
 * @param plaintext 明文
 * @param plain_len 明文长度
 * @param ciphertext 输出密文
 * @param cipher_len 输出密文长度
 * @param key 结构体
 * @return 0=成功，1=失败
 */
uint8_t cdcb_encrypt(void *key, 
                    const uint8_t *plaintext,
                    const uint32_t plain_len,
                    uint8_t *ciphertext,
                    uint32_t *cipher_len);

/**
 * @brief 整字节批量解密
 * @param ciphertext 密文
 * @param cipher_len 密文长度
 * @param plaintext 输出明文
 * @param plain_len 输出明文长度
 * @param key 结构体
 * @return 0=成功，1=失败
 */
uint8_t cdcb_decrypt(void *key,
                    uint8_t *plaintext,
                    uint32_t *plain_len,
                    const uint8_t *ciphertext,
                    const uint32_t cipher_len);

// 外部依赖函数（需自行实现）
uint16_t CDCB_kid_rotate(uint16_t base, uint8_t offset);
uint16_t CDCB_kid_to_base(uint16_t cipher, uint8_t *offset);

#endif