# Rootance 统一 `AccountId` 设计规范

**[English](account-id-design.md) | [简体中文](account-id-design.zh-CN.md)** · [白皮书](whitepaper.zh-CN.md) · [协议与密码学蓝图](blueprint.zh-CN.md) · [门限 ML-DSA](threshold-mldsa65.zh-CN.md) · [PQ-TKD](pq-tkd.zh-CN.md) · [MTC 证书](merkle-tree-certificates.zh-CN.md) · [治理与权责规范](governance-and-roles.zh-CN.md) · [用户与开发者指南](user-guide.zh-CN.md) · [API 参考](api-reference.md)

本文档是 **Rootance `AccountId`** 的唯一权威规范（`rta-core`）。

---

## 1. 概述与核心不变量

Rootance 在全协议栈使用**单一、统一的 16 字节 `AccountId`**，覆盖 L1 PoS-BFT 账本状态、Passkey 交易、ACME v2（`kid`）、`PQ-ICCSA`、`PQ-TKD`、证书归属、验证者委托、恢复守护者、收益池与 CLI 工具。

协议强制保证以下 6 条核心不变量：

- **I-1（全局唯一命名空间）**：链上状态、HTTP/CBOR RPC 与 ACME v2 网关共用同一套账户标识，不存在第二类账户 ID。
- **I-2（严格三态双射）**：原始字节（`[u8; 16]`）、无符号整数（`u128`）与规范 22 字符 Base64URL 字符串之间构成精确的 1 对 1 双射；不存在两个不同字符串解码为同一个 `AccountId`。
- **I-3（大端保序同构）**：`a.to_bytes() < b.to_bytes()` $\iff$ `a.to_u128() < b.to_u128()`。所有确定性内存排序（`BTreeMap`、`OverlayMap`、范围扫描）均以此数值/字节序为准；统一活跃状态树键按 `Sha256("RTA-STATE-V8|ACCT|" || id_bytes)` 承诺入 `state_root`。
- **I-4（系统保留区隔离）**：`0..=u32::MAX` 区间永久保留给协议内部使用，禁止任何用户注册。
- **I-5（可验证派生与密钥持有证明）**：所有用户账户必须由 `derive_account_id(alg, canonical_pk, nonce: u128)` 派生，且不属于系统保留区、未被占用，并在开户时证明私钥持有（链上 `RegisterAccount` 强制 `COSE_Sign1` PoP；ACME `new-account` 由外层 JWS 签名证明）。
- **I-6（永久占位与密钥解耦）**：账户一旦注册上链，`AccountId` 永不随密钥轮换或后量子升级而改变，且永不删除或回收重注册。

---

## 2. 规范形态与传输编码

### 2.1 三种等价形态

`AccountId` 为定长 **128-bit（16 字节）** 标识，具有三种等价形态：

| 形态 | 类型 | 宽度 / 长度 | 字节序 / 编码规则 | 主要适用场景 |
| :--- | :--- | :---: | :--- | :--- |
| **原始字节** | `[u8; 16]` | 16 字节（128 bit） | 网络字节序（大端 / Big-Endian） | 状态主键、CBOR `bstr(16)`、SHA3-256 哈希输入、COSE `external_aad` |
| **无符号整数** | `u128` | 128 bit | `u128::from_be_bytes` / `to_be_bytes` | 系统保留区判定（`<= u32::MAX`）、系统常量定义、靓号位掩码匹配 |
| **规范字符串** | ASCII `str` | **22 字符** | **RFC 4648 §5 Base64URL，无 `=` 填充** | URL 与 ACME `kid`、JSON 字段、CLI 参数、`TKD` 身份前缀、二维码、日志 |

**采用大端序的原因**：
1. 字节字典序与 `u128` 数值序完全一致（适配 `BTreeMap`、`OverlayMap` 与确定性 KV 范围扫描）。
2. 系统保留区 `0..=u32::MAX` 的高 **12 字节（96 bit）**全为 `0`。由于 $96 = 16 \times 6$ 恰好整除 6，**所有系统保留 ID 在 Base64URL 中精确以 `AAAAAAAAAAAAAAAA`（16 个 `'A'`）开头**。
3. 靓号前缀（如 `PANDA...`）从左到右直接对应最高有效字节（`bytes[0..]`）。

### 2.2 严格 Base64URL No-Padding 规则

> [!IMPORTANT]
> **必须拒绝非规范末尾填充位（Non-Canonical Trailing Bits）。**
> 16 字节 = 128 bit，而 22 个 Base64URL 字符编码 $22 \times 6 = 132$ bit，多出 **4 个末尾填充位**。若允许非零填充位，同一个 `AccountId` 将对应 **16 种不同字符串**，引发路由歧义与 `TKD` 身份延展性漏洞。

```text
字节布局 (128 bit):  [ b0 ][ b1 ] ... [ b14 ][ b15: hh_xxxx_yy ]
字符布局 (132 bit):  [ c0 ][ c1 ] ... [  c20: 6b ][ c21: yy_0000 ]
                                                         ▲   ▲▲▲▲
                                              b15 低 2 位    必须全为 0
```

合法的 `AccountId` 字符串必须同时满足：
1. 长度严格等于 **22** 个 ASCII 字节（禁止首尾空白字符）。
2. 禁止包含 `=` 填充符。
3. 字符集严格限定为 RFC 4648 §5 Base64URL：`[A-Z]`、`[a-z]`、`[0-9]`、`-`、`_`（禁止 `+` 与 `/`）。
4. 第 22 个字符（下标 `21`）低 4 位必须为 `0000`，因此只能是 **`A`**、**`Q`**、**`g`** 或 **`w`**。
5. 等价正则表达式：`^[A-Za-z0-9_-]{21}[AQgw]$`。

> [!WARNING]
> **ASCII 字典序 ≠ Base64URL 数值序。**
> ASCII 码顺序为 `'-' (45) < '0'-'9' (48..57) < 'A'-'Z' (65..90) < '_' (95) < 'a'-'z' (97..122)`，而 Base64URL 码值顺序为 `A-Z (0..25) < a-z (26..51) < 0-9 (52..61) < - (62) < _ (63)`。
> 示例：`_AAAAAAAAAAAAAAAAAAAAA` 的 `u128` 数值（`0xFC...`）大于 `aAAAAAAAAAAAAAAAAAAAAA`（`0x68...`），但 ASCII 比较 `'_' < 'a'`。共识树与索引必须按 `[u8; 16]` / `u128` 排序，严禁按 Base64URL 字符串排序。

### 2.3 编码方案对比

| 编码方案 | 16B 长度 | URL 路径安全 | 靓号表现力 | 内建校验和 | 说明 |
| :--- | :---: | :---: | :--- | :---: | :--- |
| **Base64URL (no pad)** | **22** | 是（RFC 3986 unreserved） | **强**（支持大小写单词如 `PANDA`） | 无（见 §2.4） | **采用** — 最短定长 URL 安全表示 |
| Hex（小写） | 32 | 是 | 弱（仅十六进制字符） | 无 | 长 45% |
| UUID | 36 | 是 | 弱 | 无 | 长 64% |
| Base58 | 1..22（变长） | 是 | 强 | +4B（27–28 字符） | 变长且大整数除法开销高 |
| Crockford Base32 | 26 | 是 | 中（全大写，缺 `ILOU`） | 可选 | 多 4 字符 |
| Bech32m | 36（含 HRP + 6B） | 是 | 中（全小写，缺 `bio`） | 强（BCH） | 长 64% |

### 2.4 防误输、`-` 开头与 DNS 标签处理

- **防误输保护**：`TransferRta` 要求收款账户必须已上链注册。即使全网达到 $N = 10^9$ 个活跃账户，手误改错 1 个字符撞中其他已注册账户的概率仅为 $10^9 / 2^{128} \approx 2.9 \times 10^{-30}$。离线 UX/二维码可附加可选 4 字符校验和 `URL_SAFE_NO_PAD(SHA3-256("RTA-ADDR-CHK|" || raw_16)[0..3])`（如 `rta:<22-b64url>?chk=<4-b64url>`）。
- **全量无截断展示**：22 字符足够紧凑，UI 与 CLI 应始终完整展示全部字符，避免截断导致的地址投毒攻击。
- **连字符 `-` 开头**：约 $1/64 \approx 1.56\%$ 的随机 ID 以 `-` 开头，CLI 工具必须支持 `--flag=<value>` 语法（以及允许 `-` 开头的位置参数值）。
- **DNS 标签**：Base64URL 区分大小写且含 `_`，不得直接作为 RFC 1035 DNS 标签使用；需嵌入 DNS 时应显式转换为小写 Hex（32 字符）或 Base32Hex（26 字符）。

### 2.5 双轨传输与快照序列化

| 值类型 | 人类可读格式（JSON / HTTP / TOML） | 二进制 CBOR（RFC 8949 / `cbor2`） | 设计理由 |
| :--- | :--- | :--- | :--- |
| **`AccountId`** | `string`（22 字符规范 Base64URL） | **Major Type 2 `bstr(16)`**（共 17 字节） | 可直接作 JSON 对象键并避开 JS 53-bit 精度截断；二进制体积最小 |
| **`derivation_nonce: u128`** | **`string`**（无前导零十进制整数：`"0"` 或 `[1-9][0-9]*`） | **Major Type 2 `bstr(16)`**（大端序） | 避免 JSON 的 IEEE-754 53-bit 精度丢失与 CBOR 原生无符号整数 `u64` 上限 |

---

## 3. 系统保留 ID 空间（`0 ..= u32::MAX`）

- **保留区间**：`0u128 ..= 0xFFFF_FFFFu128`（共 $2^{32} = 4{,}294{,}967{,}296$ 个 ID）。
- **用户可注册区间**：`0x1_0000_0000u128 ..= u128::MAX`（共 $2^{128} - 2^{32}$ 个 ID；随机派生撞入保留区概率为 $2^{-96} \approx 1.26 \times 10^{-29}$）。
- **判定条件**：`id.to_u128() <= u32::MAX as u128`（等价于 `bytes[..12] == [0u8; 12]`，或 Base64URL 以 `AAAAAAAAAAAAAAAA` 开头）。

### 3.1 分层子空间分配

| `u32` 区间（十六进制） | 数量 | 用途分类 | 主网状态 |
| :--- | :---: | :--- | :---: |
| `0x0000_0000` | 1 | 零地址 / 空引用 / 黑洞（`ZERO`） | 保留（不可操作） |
| `0x0000_0001 ..= 0x0000_00FF` | 255 | L1 核心协议收益池与国库 | 启用 |
| `0x0000_0100 ..= 0x0000_0FFF` | 3,840 | 内置 `sys::*` 系统模块保留账户 | 保留 |
| `0x0000_1000 ..= 0x0000_FFFF` | 61,440 | 协议级 CA / 根轨道 / 官方见证者标识 | 保留 |
| `0x0001_0000 ..= 0x000F_FFFF` | 983,040 | 创世验证者与委员会预留段 | 创世分配 |
| `0x0010_0000 ..= 0x00FF_FFFF` | 15,728,640 | 链上治理批准的机构保留段 | 仅治理激活 |
| `0x0100_0000 ..= 0x7FFF_FFFF` | ~2.13B | 未来协议扩展（跨链桥、子网等） | 预留 |
| `0x8000_0000 ..= 0xFFFF_FFFF` | $2^{31}$ | Devnet / 本地测试网 / 单元测试预留 | **主网强制禁止** |

### 3.2 具名系统常量

| 常量名 | `u32` 值 | 16 字节 Hex | 22 字符 Base64URL | 用途 |
| :--- | :---: | :--- | :--- | :--- |
| `ZERO` | `0` | `00000000000000000000000000000000` | `AAAAAAAAAAAAAAAAAAAAAA` | 零地址 / 空引用 |
| `SIGNER_POOL` | `1` | `00000000000000000000000000000001` | `AAAAAAAAAAAAAAAAAAAAAQ` | 最高 40% L2 门限签名者工作池（按满编容量基准 `target_l2_workload_units` 线性铸入，按封顶本金 × 工作量单位计奖） |
| `ARCHIVE_POOL` | `2` | `00000000000000000000000000000002` | `AAAAAAAAAAAAAAAAAAAAAg` | 最高 15% MTC-CT 归档与见证储备池（2% 总供应量水位顶，达顶停铸） |
| `INSURANCE_POOL` | `3` | `00000000000000000000000000000003` | `AAAAAAAAAAAAAAAAAAAAAw` | 默认最高 5% PKI 误签保险储备池（5% 总供应量水位顶，达顶停铸；另接收 50% 罚没） |
| `TREASURY_POOL` | `4` | `00000000000000000000000000000004` | `AAAAAAAAAAAAAAAAAAAABA` | 默认最高 5% 生态、研发与合规审计链上财库储备池（与保险共享 10% 治理包络，10% 总供应量水位顶，创世首日注资 30%） |
| `GATEWAY_PROPOSER` | `5` | `00000000000000000000000000000005` | `AAAAAAAAAAAAAAAAAAAABQ` | 单机 Devnet 默认出块者 |
| `VALIDATOR_POOL` | `6` | `00000000000000000000000000000006` | `AAAAAAAAAAAAAAAAAAAABg` | 35% L1 验证者 / 委托人奖励池（按自质押 + 委托出的质押比例计入） |
| `SYS_RTA` | `256` (`0x100`) | `00000000000000000000000000000100` | `AAAAAAAAAAAAAAAAAAABAA` | `sys::rta` 模块标识 |
| `SYS_PQ_TKD` | `257` (`0x101`) | `00000000000000000000000000000101` | `AAAAAAAAAAAAAAAAAAABAQ` | `sys::pq_tkd` 模块标识 |
| `SYS_MTC_CT` | `258` (`0x102`) | `00000000000000000000000000000102` | `AAAAAAAAAAAAAAAAAAABAg` | `sys::mtc_ct` 模块标识 |
| `SYS_DACME` | `259` (`0x103`) | `00000000000000000000000000000103` | `AAAAAAAAAAAAAAAAAAABAw` | `sys::dacme` 模块标识 |
| `SYS_ICCSA` | `260` (`0x104`) | `00000000000000000000000000000104` | `AAAAAAAAAAAAAAAAAAABBA` | `sys::iccsa` 模块标识 |
| `SYS_GOVERNANCE` | `261` (`0x105`) | `00000000000000000000000000000105` | `AAAAAAAAAAAAAAAAAAABBQ` | `sys::governance` 模块标识 |
| `TESTNET_RESERVED_START` | `0x8000_0000` | `00000000000000000000000080000000` | `AAAAAAAAAAAAAAAAgAAAAA` | Devnet / 测试预留起点 |
| `SYSTEM_RESERVED_MAX_ID` | `0xFFFF_FFFF` | `000000000000000000000000ffffffff` | `AAAAAAAAAAAAAAAA_____w` | 保留区上界（含） |
| `FIRST_USER_ID` | `u32::MAX + 1` | `00000000000000000000000100000000` | `AAAAAAAAAAAAAAABAAAAAA` | 首个可注册用户 ID |

### 3.3 访问控制矩阵

系统保留账户在创世时初始化，默认 `credentials` 为空且 `pq_lock = true`，仅共识内核可直接入账与结算。

| 操作 | `ZERO (0)` | 其他保留 ID（`1..=u32::MAX`） | 错误码 |
| :--- | :---: | :---: | :--- |
| `RegisterAccount` / `/acme/new-account` / `/chain/faucet` | 拒绝 | 拒绝 | `ACCOUNT_ID_SYSTEM_RESERVED` |
| 作为交易 `sender` | 拒绝 | 拒绝 | `ACCOUNT_ID_SYSTEM_RESERVED` |
| `TransferRta`（`to`）/ `BurnRtaForGas`（`recipient`）/ `TransferGas`（`to`） | 拒绝 | 拒绝 | `ACCOUNT_ID_SYSTEM_RESERVED` |
| `SetGuardianRecovery`（`guardian_account`）/ `StageAccountRecovery`（目标及替换凭证） | 拒绝 | 拒绝 | `ACCOUNT_ID_SYSTEM_RESERVED` |
| `DelegateStake` / `RedelegateStake`（`validator_account` / `new_validator_account`） | 拒绝 | 拒绝 | `ACCOUNT_ID_SYSTEM_RESERVED` |
| 区块奖励分配 / Slashing 入池（内核内部） | 拒绝 | 允许 | — |

---

## 4. 确定性派生与靓号机制

### 4.1 公钥规范化

为避免同一把密钥因编码形式不同而派生出多个 ID，派生与入链前必须使用唯一规范公钥编码：

| 算法 | COSE 算法号 (`i32`) | 规范编码格式 | 精确长度 | 校验规则 |
| :--- | :---: | :--- | :---: | :--- |
| `ML-DSA-65` | `-49` | NIST FIPS 204 原始公钥字节 | **1,952 B** | FIPS 204 公钥解码校验 |
| Rootance 混合凭证 | `-65570` | 压缩 P-256 ‖ ML-DSA-65 ‖ RP ID SHA-256 | **2,017 B** | 两把子钥均须为规范编码，RP 摘要须匹配键 4。 |
| `ES256`（NIST P-256） | `-7` | SEC1 **压缩**曲线点（首字节 `0x02` 或 `0x03`） | **33 B** | 合法 P-256 曲线点（排除无穷远点） |

接收 JWK `(x, y)` 或 65 字节非压缩 SEC1 的外部 SDK/网关须先转为 33 字节压缩 SEC1；链上状态机严格拒绝非规范 65 字节输入。

### 4.2 派生公式

```text
domain   = b"RTA-ACCOUNT-ID|"                       // 15 字节 ASCII 域标签（永久固定）
alg_be   = (alg as i32).to_be_bytes()               //  4 字节大端有符号 int32
pk_len   = (pk_bytes.len() as u32).to_be_bytes()    //  4 字节大端无符号 uint32
nonce_be = nonce.to_be_bytes()                      // 16 字节大端无符号 uint128

digest   = SHA3-256(domain || alg_be || pk_len || pk_bytes || nonce_be)
id_bytes = digest[0..16]                            // 取前 128 bit（NIST SP 800-107）
```

- **默认 `nonce`**：普通开户默认使用 `nonce = 0`。
- **单公钥多子账户**：同一把 Passkey / HSM 密钥可通过 `nonce = 0, 1, 2, ...` 派生多个资金与权限隔离的独立账户，无需额外保存多把后量子私钥。
- **跨语言通用**：采用标准 `SHA3-256`（FIPS 202），Rust、Python（`hashlib.sha3_256`）、Go（`crypto/sha3`）、TypeScript（`@noble/hashes/sha3`）均可原生复现。

### 4.3 `nonce` 置尾与单置换靓号加速

将 `nonce` 置于哈希输入**末尾**，挖矿器只需预先吸收 `(domain || alg_be || pk_len || pk_bytes)` 一次，每次尝试仅克隆约 224 字节的 SHA3-256 海绵状态。对于当前及未来全部 NIST FIPS 204 与 P-256 公钥长度，预吸收余数加上 16 字节 `nonce` 均严格小于 SHA3-256 的 136 字节块率，**每次尝试仅需 1 次 `Keccak-f[1600]` 置换**：

| 算法 | 固定头 + 规范公钥 | 完整 136B 块数 | 余数 `rem` | `rem + 16B nonce` | 置换次数 / 次尝试 | 相对 `nonce` 前置加速 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `ES256`（33 B） | 56 B | 0 | 56 B | **72 B** (`< 136`) | **1** | 1× |
| `ML-DSA-44`（1,312 B） | 1,335 B | 9 | 111 B | **127 B** (`< 136`) | **1** | 10× |
| `ML-DSA-65`（1,952 B） | 1,975 B | 14 | 71 B | **87 B** (`< 136`) | **1** | **15×** |
| `ML-DSA-87`（2,592 B） | 2,615 B | 19 | 31 B | **47 B** (`< 136`) | **1** | **20×** |

该布局在不降低任何密码学安全下界的前提下，消除了后量子密钥的靓号挖矿性能惩罚。

### 4.4 靓号挖矿工程特性

1. **位掩码零编码热循环**：对精确大小写前缀（长度 $k$），直接在高 $6k$ 位执行 `(id_u128 & mask) == target` 比较，未命中时无需做 Base64URL 编码（例如 `PANDA` 退化为 `(top_u32 & 0xFFFF_FFFC) == 0x3C03_4300`）。
2. **无冲突并行分片**：将 `nonce: u128` 拆分为 `(random_session_u64 << 64) | counter_u64`，多线程、多机或重启挖矿均不重复做功，且不暴露实际尝试次数。
3. **后缀合法性约束**：非空后缀的末位字符必须属于 `{A, Q, g, w}`（开启 `--ignore-case` 时为 `{a, q, g, w}`）。精确匹配以 `AAAAAAAAAAAAAAAA`（16 个 `'A'`）开头的前缀会被拒绝，因其完全落入系统保留区。
4. **零私钥外包挖矿**：派生函数仅输入**公钥**。格密码 `ML-DSA-65` 不支持椭圆曲线式的加法分裂密钥，而通过 `nonce: u128` 解耦，用户可安全地将公钥交给第三方 GPU 矿池，取回 `nonce` 后本地执行 1 次 SHA3-256 即可验真，私钥全程不离机。

### 4.5 靓号算力成本估算

参考算力：16 核现代桌面 CPU 并行单块 `Keccak-f[1600]` 约 **200 MH/s**（现代 GPU 约 **2–10 GH/s**）。

| 前缀长度 $k$ | 严格大小写 ($64^k$) | ~16 核 CPU 耗时 | 纯字母忽略大小写 ($32^k$) | ~16 核 CPU 耗时 |
| :---: | :---: | :---: | :---: | :---: |
| `2`（如 `QT`） | $4{,}096$ | `< 0.1 ms` | $1{,}024$ | `< 0.1 ms` |
| `3`（如 `RTA`） | $262{,}144$ | `~1.3 ms` | $32{,}768$ | `~0.2 ms` |
| `4`（如 `PAND`） | $16.8 \times 10^6$ | `~0.08 s` | $1.05 \times 10^6$ | `~5 ms` |
| `5`（如 `PANDA`） | $1.07 \times 10^9$ | `~5.4 s` | $33.6 \times 10^6$ | `~0.17 s` |
| `6`（如 `PANDA_`） | $68.7 \times 10^9$ | `~5.7 min` | $1.07 \times 10^9$ | `~5.4 s` |
| `7`（如 `QUANTUM`） | $4.40 \times 10^{12}$ | `~6.1 h` | $34.4 \times 10^9$ | `~2.9 min` |
| `8` | $2.81 \times 10^{14}$ | GPU 集群 | $1.10 \times 10^{12}$ | `~1.5 h` |

*(数字、`-` 与 `_` 不区分大小写，每字符因子恒为 $64$。)*

---

## 5. 统一账户状态模型与协议联动

```mermaid
flowchart LR
    ID["AccountId\n16B / u128 / 22 字符 Base64URL"]
    L1["AccountState（链上唯一事实来源）\n键 1..=11 热核心：credentials + pq_lock + epoch/nonce + liquid_urta + gas\n键 12..=15 按需冷扩展：stake / vesting / recovery / validator_consensus"]
    ACME["AcmeAccountMeta（网关协议视图）\nactive_cred_id / thumbprint\ncontacts（链下 PII） / status / sponsor_id"]
    OWN["全系统归属索引（value = AccountId）\nchain.cert_owners · chain.identity_registry\ncert_id_to_account · orders · authzs"]

    ID --> L1
    ID --> ACME
    ACME -- "JWS 验签与 pq_lock 直读链上" --> L1
    OWN --> ID
```

### 5.1 链上 `AccountState`（唯一事实来源）

提交至统一状态根（`state_root`）下的 `RTA-STATE-V8|ACCT|` 命名空间，轻客户端可据此针对已终局区块校验单个账户的存在性或不存在性（`GET /chain/account/{id}/proof`、`rta-cli verify account-proof`）。`AccountState` 采用**紧凑 15 键 CBOR 布局（`1..=15`）**，将高频鉴权与余额核心字段（`1..=11`）同四项按需分配的 `Option<Box<...>>` 冷扩展（`12..=15`，为空时在内存与线上编码中完全省略）严格解耦：

- **身份与认证（`1..=6`）**：`account_id`（`1`，`AccountId`）、`credentials`（`2`，`BTreeMap<cred_id, PasskeyCredential>`）、`pq_lock`（`3`，`bool`，不可逆量子棘轮，开启后同时在 L1 交易与 ACME 网关永久禁止 `ES256`）、`key_epoch`（`4`，`u64`）、`tx_nonce`（`5`，`u64`）以及可选 `inline_pq_auth_anchor`（`6`，零建表模式 0 PQ-Auth 内联根锚点；带锚点账户在撤销凭证、守护恢复、ACME 换钥及治理轮换后均须保留至少一把后量子凭证）。
- **原生流通余额与纯 BME 单跳 `Gas`（`7..=11`，`1 RTA = 1_000_000 uRTA`）**：
  - `liquid_urta`（`7`，`u64`）：原生流通 `uRTA` 余额（对外支出时同时受 `vesting` 未解锁底线约束）。
  - `minted_gas`（`8`，`u64`，可转 1 次，由 `BurnRtaForGas` 100% 永久销毁 `RTA` 铸入）与 `received_gas`（`9`，`u64`，0 跳、仅可消费，由 `TransferGas` 转入或押金退回；消费时**优先**于 `minted_gas`）。所有账户权利平等；质押**不**赠送免费 `Gas`。
  - `locked_storage_gas`（`10`，[可验证记录](verifiable-records.zh-CN.md)可退存储保证金，零值省略）与 `locked_governance_gas`（`11`，[团队投票](verifiable-records-reference.zh-CN.md#团队透明投票)提案/选票托管金，含[密封投票](verifiable-records-reference.zh-CN.md#密封投票)具名公共提取预留的 50 Gas，零值省略）。账户 `total_gas` 仅统计可消费余额（`minted_gas + received_gas`）。
- **按需分源质押与 `Q64.64` 惰性分红扩展（`12`，`stake: Option<Box<AccountStakeState>>`）**：
  - 自创世第 0 块原生启用（[分源质押](verifiable-records-reference.zh-CN.md#分源质押)）：独立维护 `l1_self_bond_urta` + `l1_self_warmup`、`l2_signer_bond_urta`、`outbound_delegated_urta`、`inbound_delegated_urta` + `inbound_warmup`、最多 8 个按来源隔离的 `unbonding` 冷却批次（L1 验证/委托按 BFT 物理时钟执行 **14 天**冷却，L2 门限签名者自绑执行 **28 天**冷却）、`validator` 与 `signer` 两池 `Q64.64` F1 分红游标、待封块 `pending_system` 及 `l2_reward_active`。
  - **活跃 L1 名册与按工作量封顶的 `SIGNER_POOL` 门控**：自质押与受托佣金仅在 `!l1_roster_inactive`（位于活跃 L1 验证者名册内）时计入 `VALIDATOR_POOL` 权重；`l2_reward_active` 对在任、未被罚没禁闭且未因连续缺席停奖（`l2_missed_duties < 2`）的委员会成员按 `min(l2_signer_bond_urta, 5 × min_l2_bond) × l2_workload_units`（`Root = 1`、`Ica = 2`、`Tkd = 3`）计入 `SIGNER_POOL` 权重，未入选委员会、被禁闭或连续缺席停奖节点权重为 `0`。
  - **零质押自动折叠**：当全部本金、转入/转出委托、冷却槽、在任委员会状态及已结整单位奖励均归零时，亚微单位小数余数自动回收至全局 `F1Pool`，`stake` 自动折叠回 `None`（允许账户移出常驻内存并分页落盘）。
- **按需悬崖 + 线性归属锁仓扩展（`13`，`vesting: Option<Box<VestingSchedule>>`）**：
  - 记录 `(initial_locked_urta, start_unix_ms, cliff_unix_ms, end_unix_ms)`。锁仓期内本金可自由参与质押、委托、转委托与解押，且 `ClaimStakingRewards` 领取的质押收益位于 `unvested_floor(now_ms)` 之上、立即可自由支配。
  - 所有对外扣减（`TransferRta`、`BurnRtaForGas`、`RegisterAccount` / `BatchRegisterAccounts` 注资、网关/EAB 代付烧币、治理 `AccountTreasurySpend`）统一强制 `post_tx_own_total >= unvested_floor(now_ms)`（违者拒绝并返回 `VESTING_LOCKED`）。共识罚没自动将 `initial_locked_urta` 下调至剩余 `own_total_urta`，归属期结束（`now >= end_unix_ms`）后的首次对外扣减自动清除 `vesting = None`。
- **按需守护恢复与验证者 `RANDAO` 扩展（`14..=15`）**：
  - `recovery`（`14`，`Option<Box<AccountRecoveryState>>`）：互斥保存单一 `guardian_account` 或 [PQ-Auth](verifiable-records-reference.zh-CN.md#pq-auth-设备登录与恢复) `guardian_policy_ref`、`pending_recovery` 与 `recovery_frozen_until_unix_ms`（同时支持至少 72 小时延迟的治理[凭证交割](verifiable-records-reference.zh-CN.md#协议治理)）。
  - `validator_consensus`（`15`，`Option<Box<ValidatorConsensusState>>`）：仅在出块验证者账户上按需分配无状态种子 `RANDAO` 字段 `randao_nonce: u64` 与 `randao_commit: [u8; 32]`。
- `derivation_nonce` 仅在开户时一次性校验，不存储在 `AccountState` 中。

### 5.2 网关 `AcmeAccountMeta`（链下协议视图）

直接以 `AccountId` 为主键，不复制权威公钥与 `pq_lock`：

- `account_id`：与链上 `AccountState.account_id` 完全一致。
- `active_cred_id`：指向链上 `AccountState.credentials` 中当前绑定给 ACME 的凭证。
- `thumbprint`：RFC 7638 JWK 指纹缓存，用于反向查找（遵循 RFC 8555 在活跃 ACME 账户间保持唯一）。
- `contacts`：链下联系信息（如 `mailto:`），不上链以满足隐私最小化。
- `status`：`valid` | `deactivated`。停用 ACME 接入**不会**冻结链上 `RTA` 余额与质押。
- `sponsor_id`：可选 Web2 EAB Sponsor 标识，指向标准已注册链上 `AccountId`。

由于 ACME JWS 验签**直接读取链上 `AccountState` 的 `credentials[active_cred_id]` 与 `pq_lock`**，链上开启 `pq_lock` 或吊销凭证会立即在 ACME 网关生效，不存在状态分裂。

### 5.3 路由、归属与 `TKD` 绑定

- **REST / ACME 路由**：
  - `GET /chain/account/{22-b64url}`
  - `POST /acme/acct/{22-b64url}` 与 `POST /acme/acct/{22-b64url}/orders`
  - ACME `kid`：`{base_url}/acme/acct/{22-b64url}`
- **证书与 URI 归属**：`chain.cert_owners`（`serial_be -> AccountId`）、`chain.identity_registry`（`identity_uri -> IdentityRegistration`）、`cert_id_to_account`、`AcmeOrder.account_id` 与 `AcmeAuthz.account_id` 全部直接存储 `AccountId`。
- **`PQ-TKD` 身份绑定**：`DeriveTkdIdentityKey`、`DeriveTkdByKey` 与网关 `POST /pki/tkd/derive` 通过强类型 `TkdIdentityScope` 绑定身份域——`AccountPrivate { owner }`（`"self:{22-char-b64url}"` + `sub_identity`，仅限 `owner` 授权提取）、`VerifiedDomain { identity_uri }`（`"dacme:{identity_uri}"`，须具备经核验的 DNS / `IdentityRegistry` 控制权）、`TimeLock { unlock_height }`（`"timelock:{unlock_height}"`，达高度后免许可提取）、`TimeLockUnixSec { unlock_unix_secs }`（`"chain:{chain_id}|timelock-utc:{secs}"`，默认子身份 `"public"`，BFT 时钟到达 `unlock_unix_secs * 1000` 后免许可提取并支持一次写死归档至 `NS_BEACON`）、`AppStateGuarded`（`"chain:{chain_id}|app:self:{22-char-b64url}:{slug}:{instance}:{policy}"`，须满足集合的 `tkd_read_guard`）与共识保留域 `BeaconRound { round }`（`"chain:{chain_id}|beacon-round:{round}"`，默认子身份 `"seed"`），同时向后兼容 `CallAppVaultDerive`（`"{22-char-b64url}:{identity_suffix}"`）。
- **Web2 EAB Sponsor**：Sponsor 为标准注册用户账户（`AccountId > u32::MAX`），通过 `kid -> AccountId` 映射（可显式配置，或在 Devnet 创世时由 `derive_account_id(ML-DSA-65, pk, 0)` 生成）。

### 5.4 开户校验与强制密钥持有证明（PoP）

```mermaid
sequenceDiagram
    participant U as Client / rta-cli / Certbot
    participant G as 统一 HTTP 网关
    participant K as Chain 内核

    alt 链上 RegisterAccount 交易
        U->>G: POST /chain/tx (new_account_id, initial_cred, derivation_nonce, initial_pop, pq_lock, ...)
        G->>K: produce_and_finalize_block
        K->>K: 1. 校验规范 initial_cred (ES256 须为 33B 压缩)
        K->>K: 2. 断言 derive_account_id(alg, pk, derivation_nonce) == new_account_id
        K->>K: 3. 断言 !new_account_id.is_system_reserved()
        K->>K: 4. 断言 !accounts.contains_key(&new_account_id)
        K->>K: 5. 校验由 initial_cred 签发的强制 COSE_Sign1 initial_pop
        K->>K: 6. 校验 pq_lock 与注资余额并原子写入 AccountState
        K-->>U: 200 OK（单机） / 202 Accepted（Simplex 交易池）
    else ACME POST /acme/new-account
        U->>G: JWS(jwk) { contact, [accountNonce], [accountId], [externalAccountBinding] }
        G->>G: 校验外层 JWS（天然 PoP）并规范化公钥
        G->>K: 未传 accountNonce 时先按 thumbprint 查找，否则默认 nonce = "0"<br/>派生并校验 accountId 与 !is_system_reserved()<br/>若链上已存在且公钥匹配则直接复用（不匹配返回 409），否则新开户
        G-->>U: 201 Created / 200 OK (Location: {base}/acme/acct/{22-b64url})
    end
```

**链上 `RegisterAccount` PoP 封装（`initial_pop`）**：
- 由 `initial_cred` 私钥签发的 RFC 9052 `COSE_Sign1`（`ML-DSA-65` 使用 `alg = -49`、上下文 `b"webauthn-cose-49-mldsa65-rfc9964"`；`ES256` 使用 `alg = -7`）。
- **Payload**：`SHA3-256("RTA-ACCOUNT-POP-V5|" || len_str(chain_id) || new_account_id[16] || nonce_be128 || len_str(cred_id) || pq_lock_u8)`。
- **External AAD**：`"RTA-COSE-POP-V5|" || u32be(len(chain_id)) || chain_id || new_account_id[16] || nonce_be128`。
- **安全作用**：防止 mempool 抢注篡改 `cred_id`/`pq_lock`，并防止将初始注资误锁入无私钥公钥的黑洞。可选启用的 PQ-Auth（`Q4`）RP 绑定 WebAuthn 凭证（`-65570` 混合与绑定 RP 的 `ES256`）通过 WebAuthn 断言信封以角色 `RTA-WEBAUTHN-REGISTER-V1` 签署相同摘要。

**ACME `POST /acme/key-change`（RFC 8555 §7.3.5）**：
- 直接读取链上 `AccountState.pq_lock`，若已开启或本次请求开启 `pqLock`，则拒绝经典 `ES256` 新密钥。
- 在链上写入新凭证（`acme-rot-{key_epoch + 1}`）、递增 `key_epoch`，切换 `AcmeAccountMeta.active_cred_id` 与 `thumbprint`（旧密钥在 ACME 侧立即失效），`AccountId` 保持不变。
- **旧链上凭证处理**：默认保留在 `AccountState.credentials` 中，避免误删共享该账户的 Passkey 登录凭证；若在内层 JWS payload 中传入 `"revokeOldChainKey": true`，则在写入新凭证后同步移除旧凭证。

---

## 6. 密码学安全分析与威胁模型

| 攻击类型 | 经典复杂度 | 量子复杂度 | 协议防线 | 残余风险 |
| :--- | :---: | :---: | :--- | :---: |
| **目标原像 / 第二原像**（针对指定 `AccountId` 伪造 `(pk', nonce')`） | $2^{128}$ | $2^{64}$ 串行 Grover 深度 | 已注册账户不可覆盖；交易鉴权校验链上完整公钥（`ML-DSA-65` FIPS 204 L3） | **极低** |
| **多目标原像**（碰中 $N = 2^{30}$ 账户中的任意一个） | $2^{98}$ | $2^{49}$ 串行 Grover 深度 | 已注册账户免疫接管；`TransferRta` 禁止向未注册地址转账 | **极低** |
| **离线双密钥生日碰撞**（同一攻击者构造同 ID 的 `(pk1, n1)` 与 `(pk2, n2)`） | $2^{64}$ | $O(2^{42.7})$ BHT（QRAM）/ $\sim 2^{51.2}$ CNS | 账户永久占位不回收 + 禁止向未注册地址转账，封堵预生成地址欺诈（counterfactual fraud） | **低 / 可控** |
| **Mempool 开户抢注** | $O(1)$ | $O(1)$ | `AccountId` 绑定公钥；强制 `COSE_Sign1` PoP（或 ACME JWS）阻止篡改 `cred_id` 与 `pq_lock` | **已缓解** |
| **编码延展性**（末尾填充位 / 65B P-256 / JS 浮点精度） | $O(1)$ | $O(1)$ | 严格限定第 22 字符 ∈ `{A, Q, g, w}`、33B 压缩 SEC1、`u128` JSON 走字符串 & CBOR 走 `bstr(16)` | **已消除** |
| **靓号地址投毒** | $64^k$ | — | 定长 22 字符支持在 UI 与日志中全量无截断展示 | **低** |

> [!NOTE]
> 若未来协议扩展支持向未注册地址预先转账（预生成地址收款 / counterfactual deposit），相应流程应基于完整的 256-bit `SHA3-256` 承诺，而不应仅依赖 128-bit 抗碰撞性。

---

## 7. 域分离标签一览

| 域分离标签 | 用途 |
| :--- | :--- |
| `RTA-ACCOUNT-ID\|` | `derive_account_id(alg, canonical_pk, nonce)` |
| `RTA-ADDR-CHK\|` | 可选 4 字符 Base64URL UX 校验和 |
| `RTA-ACCOUNT-POP-V5\|` | `RegisterAccount` `COSE_Sign1` PoP 载荷摘要 |
| `RTA-COSE-POP-V5\|` | `RegisterAccount` `COSE_Sign1` PoP `external_aad` |
| `RTA-ACCT-V6\|` | `AccountState::canonical_hash()` |
| `RTA-STATE-V8\|<NS>\|` | 统一 21 命名空间 `StateDb` 状态键域分离前缀（含 `NS_TPK` 与 `NS_STAKE_CHECKPOINT`；[RFC-002](storage-architecture-rfc.zh-CN.md)） |
| `RTA-RANDAO-MASTER-SEED-V1\|` / `RTA-RANDAO-SECRET-V1\|` / `RTA-RANDAO-COMMIT-V1\|` | 验证者无状态种子 `RANDAO` 派生与哈希承诺校验 |
| `RTA-FAST-BEACON-V1\|` / `RTA-STRONG-BEACON-V1\|` / `RTA-RANDOM-TAPE-V1\|` | 逐块 `FastBeacon`、按轮次终局确认的 `StrongBeacon` 与 `derive_onchain_randomness` 派生 |
| `RTA-TKD-PUBLIC-TPK-SEED-V1\|` | 确定性公开 `RLWE-2048` 传输密钥对 `derive_public_transport_keypair` |
| `RTA-STATE-ROOT-V9-EMPTY\|` | 单机空状态的状态根 |
| `RTA-STATE-LEAF-V9\|` / `RTA-STATE-NODE-V9\|` | 单机状态树叶子与分支节点域标签（`state_tree.rs`） |
| `RTA-PASSKEY-TX\|` | `SignedPasskeyTx::signing_digest()` |
| `RTA-COSE-TX-V5\|` | `SignedPasskeyTx` `COSE_Sign1` `external_aad` |
| `RTA-L1-TX\|` / `RTA-L1-TX-WIT\|` | RFC 9162 规范交易与分离见证子树叶域标签（`0x00 \|\| tag \|\| ...`） |
| `RTA-L1-SYSOP\|` / `RTA-L1-SYSOP-WIT\|` | RFC 9162 规范系统操作与分离见证子树叶域标签 |
| `RTA-GATEWAY-OP-V7\|` | 统一网关扣费结算摘要 |
| `RTA-TX-SERIAL-V7\|` | `derive_serial_16(block_entropy, tx_index)`（门限 X.509 序列号） |
| `RTA-BLOCK-ACCOUNTING-V8\|` | 单块 E-RoT 排放、销毁回收与五池分账账务根（`block.rs`） |
| `RTA-BLOCK-STATE-ROOT-V8\|` | `FinalizedPublicBlock::compute_state_root()` |
| `RTA-BLOCK-HEADER-V8\|` | `FinalizedPublicBlock::header_hash()` |
| `RTA-MTC-DUAL-TRACK-ROOT-V3\|` | 双轨 IETF PLANTS 高度-8 瓦片透明日志承诺根（`ct_mmb_root`） |
| `RTA-THRESHOLD-21\|` | Simplex 门限协议订单、选票与证据的带长度前缀 SHA3-256 域标签 |
| `RTA-SIG-SHARE-V1\|` | `WireSigShareBundle` 副本 `COSE_Sign1` `external_aad` |
| `RTA-WIRE-SIG-SHARE-DIGEST-V3\|` | `WireSigShareBundle::canonical_digest()`（签名载荷与双签欺诈证明） |
| `RTA-SLOT-MASK-V1\|` | `WireSlotMaskOpening` 副本 `COSE_Sign1` `external_aad` |
| `RTA-WIRE-SLOT-MASK-DIGEST-V3\|` | `WireSlotMaskOpening::canonical_digest()`（争议槽位掩码揭示） |
| `RTA-PAIRWISE-MASK-V1\|` / `RTA-WIRE-PAIRWISE-MASK-DIGEST-V1\|` | 成对掩码 AEAD `external_aad` 与规范摘要 |
| `RTA-RESHARE-SELFTEST-V2\|` | `compute_reshare_selftest_digest()`（Epoch 激活自检消息摘要） |
| `RTA-TKD-SELFTEST-ATTEST-V1\|` | `TkdSelfTestAttestation` 成员 `ML-DSA-65` 共签载荷（上下文 `rta-tkd-selftest-v1`） |
| `RTA-RESHARE-AEAD-KEY-V1\|` | `ML-KEM-768` 子份额 `ChaCha20-Poly1305` AEAD 密钥派生（`crates/rta-zk`） |
| `RTA-OFFLINE-AEAD-KEY-21\|` | 离线投递密钥，绑定会话、接收者密钥指纹、共享密钥及 KEM 密文 |
| `RTA-RESHARE-SUBSHARE-AAD-V2\|` | `ML-KEM-768` 子份额 AEAD 关联数据，绑定 `(rotation_id, slot, epoch, dealer, receiver, D_{i,j})` |
| `RTA-ZK-RESHARE-DEAL-FS-V3-KB\|` | Plonky3 `ReshareDealAir` Fiat-Shamir 挑战种子（`crates/rta-zk`） |
| `RTA-ZK-RESHARE-ACC-FS-V3-KB\|` | Plonky3 `ReshareAccAir` Fiat-Shamir 挑战种子（`crates/rta-zk`） |
| `RTA-ZK-SIGN-DISPUTE-FS-V4-ZERO-Z\|` | Plonky3 `SignDisputeAir` Fiat-Shamir 挑战种子（`-V3-KB\|` 保留用于辅助检查） |
| `RTA-ZK-FS-XOF-V1\|` | `FsChallengeStream` SHA3-256 计数器模式 XOF（31-bit `KoalaBear` 5 次扩域 $\mathbb{F}_{p^5}$ 与格环挑战采样） |
| `QSHR` / `QSUB` / `QNON` / `QSGQ` / `QVTR` / `QVPT` / `QVEX` | 4 字节 `ascii_tag4` `Poseidon2KoalaBear<16>` 域标签（`poseidon.rs`），分别对应 $C_i^{(e)}$、$D_{i,j}$、$Y_i^{(b,s)}$、$C_Q$ 以及 Module-MP12 `PQ-TKD` 陷门、扰动与提取承诺 |

---

## 8. 确定性测试向量

### 8.1 派生正向向量

**ES256（`alg = -7`）— NIST P-256 生成元 $G$（规范 33 字节压缩 SEC1）**：
`pk_hex = 036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296`

| `nonce` (`u128`) | 16 字节 Hex | `u128`（十进制） | 22 字符 Base64URL | 说明 |
| :---: | :--- | :--- | :--- | :--- |
| `0` | `770c39e1cf459cabf6200c224a82ca70` | `158241613048538933437657121252098361968` | `dww54c9FnKv2IAwiSoLKcA` | 默认账户 |
| `1` | `662317c476f8b6e04b6ae35c8a4606d9` | `135763468021070783157804913459703711449` | `ZiMXxHb4tuBLauNcikYG2Q` | 第 2 个子账户 |
| `340302` | `453013abc3ca354b961a8e26d281d0de` | `91966360932761157887941889343447224542` | `RTATq8PKNUuWGo4m0oHQ3g` | `RTA` 前缀靓号 |

**ML-DSA-65（`alg = -49`）— 公式校验输入 `[0x00; 1952]`** *(仅用于核验哈希拼接，非合法 FIPS 204 公钥)*：
- `nonce = 0` → `hex = dbf26e03e5c02ed7f9a56c3ab133ba34` · `u128 = 292359698290507295897928893968030087732` · `b64u = 2_JuA-XALtf5pWw6sTO6NA`

**边界向量**：
- `u128::MAX` → `hex = ffffffffffffffffffffffffffffffff` → `b64u = _____________________w`
- `u32::MAX` → `hex = 000000000000000000000000ffffffff` → `b64u = AAAAAAAAAAAAAAAA_____w`（系统保留）
- `u32::MAX + 1` → `hex = 00000000000000000000000100000000` → `b64u = AAAAAAAAAAAAAAABAAAAAA`（可注册）

### 8.2 非法字符串拒绝向量

| 输入 | 拒绝原因 |
| :--- | :--- |
| `tTsjOhToyQvvR8hga6s07A==` | 包含 `=` 填充符 |
| `tTsjOhToyQvvR8hga6s07` | 长度为 21（应为 22） |
| `tTsjOhToyQvvR8hga6s07AA` | 长度为 23（应为 22） |
| `tTsjOhToyQvv+8hga6s07A` | 非 URL 安全字符 `+` |
| `tTsjOhToyQvv/8hga6s07A` | 非 URL 安全字符 `/` |
| ` tTsjOhToyQvvR8hga6s07A` | 含前导空白字符 |
| `tTsjOhToyQvvR8hga6s07B` | 末尾 4 bit 填充位非零（`'B'` ∉ `{A, Q, g, w}`） |
| `AAAAAAAAAAAAAAAAAAAAAR` | 末尾 4 bit 填充位非零（与 `SIGNER_POOL` 别名冲突） |
| `_____________________x` | 末尾 4 bit 填充位非零（`'x'` ∉ `{A, Q, g, w}`） |

---

## 9. CLI 速查

```bash
# 生成标准账户密钥（derivation_nonce = "0"）
rta-cli keygen --alg mldsa65 --out ./alice.json

# 生成密钥并并行挖取靓号 AccountId
rta-cli keygen --alg mldsa65 --prefix PANDA --out ./alice.json

# 为已有密钥文件重挖靓号（保留原私钥）
rta-cli vanity --key ./alice.json --prefix PANDA --ignore-case --threads 16

# 零私钥外包挖矿（仅传公钥）
rta-cli vanity --alg mldsa65 --pubkey <hex> --prefix PANDA

# 查询账户（'-' 开头 ID 可用 --id=... 传入）
rta-cli account --id=PANDAx...w

# 赞助并链上注册新账户（自动签发强制 COSE_Sign1 PoP）
rta-cli tx register-account --key ./sponsor.json --new-key ./alice.json --pq-lock --format cbor
```

`rta-cli` 密钥文件记录 `account_id`（22 字符 Base64URL）与 `derivation_nonce`（规范十进制 `u128` 字符串）；ACME `kid` 始终确定性表示为 `{base_url}/acme/acct/{account_id}`。
