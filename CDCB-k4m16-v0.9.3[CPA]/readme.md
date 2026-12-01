# CDCB-K4M16 v0.9.3 [CPA]

> 基于旋转不等价码的轻量级对称加密库；本目录为 **CPA 消息加密**版本。
> 版本：**v0.9.3**（相对 v0.9.2 的变更见 §1）

---

## 1. 相对 v0.9.2 的变更

| # | 变更 | 说明 |
|---|---|---|
| 1 | **随机源规范化** | `CDCB_RAND_FILL`：Linux `getrandom` / Windows `BCryptGenRandom` / macOS `arc4random_buf`；MPT 框架内用 `MPT_Random`（无种子=硬件随机，有种子=确定性派生）。 |
| 2 | **洗牌去偏** | 旧版 4 位 nibble 取模（`raw % (j+1)`，16 不整除时偏置）→ **SHA-256 派生 8 位 + 拒绝采样**；列分布 TV 从 7.1% 降到 2.1%，列间 TV 从 24.1% 降到 4.9%。 |
| 3 | **`cdcb_sha256` 双路** | MPT 环境：`MPT_Random(out, 32, seed, len)`（与 `SHA256(seed\|\|counter_be)` 对齐）；独立环境：crypto-algorithms（公共领域）+ `counter_be`。 |
| 4 | `USE_ITER` 默认 **0** | 16 位 `iter_state` 机制保留，但默认关闭（实测启用时引入位置相关统计偏差，待修正）。 |
| 5 | `delta` 保留 | 帧首初始状态决定的常数偏移，保留（删掉会显著削弱 IND-CPA）。 |
| 6 | 实验数据 | `data/`：IND-CPA（STEP 1–16）、洗牌偏置（TV）、round-trip。 |

> **测试脚本不随本目录发布**。数据与复现口径见 §4，读者可按说明自行验证。

---

## 2. 文件与构建

```
cdcb_k4m16.h / .c          基础码本、旋转、偏置、半字节加解密；洗牌（SHA-256 + 拒绝采样）
cdcb_k4m16_cpa.h / .c      CPA 消息加密（16 位状态，默认关闭迭代）
crypto-algorithms/sha256.c / .h   公共领域 SHA-256（独立环境使用）
main.c                     演示程序（加密→解密→比对）
data/                      实验数据
```

```bash
gcc -O2 -Wall -Wextra -I. -I crypto-algorithms \
    main.c cdcb_k4m16.c cdcb_k4m16_cpa.c crypto-algorithms/sha256.c -o demo
./demo
```

测试环境：Ubuntu 22.04 / gcc 11.4，`-O2 -Wall -Wextra` 零警告。

---

## 3. 接口与配置

- **推荐生产接口**：`cdcb_msg_init` / `cdcb_msg_encrypt` / `cdcb_msg_decrypt`；
- **随机源**：`CDCB_RAND_FILL`（平台 CSPRNG）；MPT 框架内自动走 `MPT_Random`；
- **`cdcb_sha256`**：MPT 环境 `MPT_Random`（有种子）；独立环境 crypto-algorithms + `counter_be`；
- **开关**（`cdcb_k4m16_cpa.h`，可用 `-D` 覆盖）：
  - `CDCB_CPA_CB_STEP_NIB`（默认 1）：每 N 个半字节重派生码本；
  - `CDCB_CPA_FEED_PLAIN`（默认 0）：是否把 actual 反馈进 `knowledge`；
  - `CDCB_CPA_USE_ITER`（**默认 0**）：是否启用 16 位状态迭代。

> **⚠️ 注意**：`USE_ITER=1` 的 16 位实现实测存在统计偏差（IND-CPA 优势 0.19–0.31），默认关闭。

---

## 4. 实验数据（`data/`）

| 文件 | 内容 |
|---|---|
| `indcpa_sweep.csv` | 标准 IND-CPA（N=3000）：STEP 1–16，默认 `ITER=0`，普通/极端全同明文 |
| `sbox_bias.csv` | 洗牌列分布 TV（改前/改后） |
| `roundtrip.txt` | 基础加解密回归（123456 + 长度 0–256 + 乱序/重放） |

**复现口径（不附脚本）**：

1. 攻击者：位置条件码字分布的对数似然比（Laplace 平滑，α=1）；
2. 训练/挑战 nonce 域独立；N=3000，σ≈0.018；
3. `Adv = |2·P(correct) − 1|`；
4. 编译：`gcc -O2 -DCDCB_CPA_CB_STEP_NIB=S -I. -I crypto-algorithms ...`。

**洗牌偏置（N=5000）**

| 指标 | v0.9.2 | v0.9.3 |
|---|---|---|
| 列分布 TV 平均 | 7.13% | **2.14%** |
| 列分布 TV 最大 | 14.88% | **2.93%** |
| 列间 TV 最大 | 24.14% | **4.88%** |

**IND-CPA（N=3000，σ≈0.018）**

（见 `data/indcpa_sweep.csv`）

---

## 5. 安全边界

- **IND-CPA（默认 ITER=0）**：STEP 1–16 全部未见显著优势（≤~1.3σ）；
- **ITER=1**：16 位迭代实测显著（0.19–0.31），默认关闭，待修正；
- **非完美 IND-CPA**：极端全同明文仍有统计残留；不声称信息论完美安全；
- **未覆盖**：侧信道、完整性校验、nonce 重放检测、明文格式校验；
- **跨端一致**：MPT 与独立环境必须使用同一 `cdcb_sha256` 构造（`SHA256(seed||counter_be)`），否则 keymat 不一致。

---

## 6. 许可与声明

- 本目录代码为个人独立研究成果；
- SHA-256 使用 Brad Conte 的 crypto-algorithms（公共领域）；
- 使用前请阅读仓库根目录的许可与知识产权声明。
