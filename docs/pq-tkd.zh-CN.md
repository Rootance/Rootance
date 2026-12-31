# `PQ-TKD`：后量子门限密钥派生与离线身份加密指南（通俗读本）

> **语言**: [English](pq-tkd.md) | 简体中文 · **关联文档**: [主密钥托管通俗科普](master-key-custody-explained.zh-CN.md) · [技术白皮书](whitepaper.zh-CN.md) · [门限 ML-DSA 签名指南](threshold-mldsa65.zh-CN.md) · [MTC 证书指南](merkle-tree-certificates.zh-CN.md) · [可信时间与随机信标指南](trusted-time-and-randomness-beacon.zh-CN.md) · [协议蓝图](blueprint.zh-CN.md) · [AccountId 规范](account-id-design.zh-CN.md) · [用户与开发者指南](user-guide.zh-CN.md)

本文面向应用开发者与普通技术读者，通俗讲解 Rootance 的 **`PQ-TKD`**（*Post-Quantum Threshold Key Derivation*，后量子门限密钥派生）子系统：它解决了什么真实痛点、为什么连参与计算的节点都偷看不到你的密钥，以及如何在应用里直接使用它。

---

## 1. 现实痛点：开发者在“中心化托管”与“助记词裸奔”之间的两难

假设你正在开发一款端到端加密云笔记、AI 智能体机密保险箱、跨设备密码同步工具，或者一套密封竞价拍卖系统，今天通常会陷入两难：

- **方案 A —— 中心化云 KMS（如 AWS KMS / 托管 Vault）**：虽然支持权限策略与账号找回，**但主密钥捏在单一云厂商手里**，存在单点泄密、宕机或合规强制调取风险。
- **方案 B —— 纯本地助记词 / 本地私钥**：虽然去除了中心化托管，**但带来了三大死结**：
  1. 在对方上线生成并公布公钥之前，你没法提前给某个域名、服务或新设备加密发消息；
  2. 一旦本地设备遗失且未备份原始私钥，加密数据就永久报废；
  3. 根本无法实现**去信任的时间锁加密**（例如：“今天加密一份文件，规定在区块高度达到 `500,000` 时自动允许任何人解密，哪怕发送者早已离线”）。

**`PQ-TKD` 提供了第三条路——抗量子门限身份加密（IBE）与盲化密钥派生**：

- 每把注册主钥有独立的公钥、门限陷门份额及终身提取额度。发送方选择覆盖目标作用域且通过认证的公钥。
- 持有主公钥和身份字符串即可离线加密，即使接收方尚未提取身份密钥。加密完全离线，无需任何网络 RPC 或客户端证明。
- 接收方发起一次授权提取请求。持有人执行不经意 SampleG，用接收方的传输公钥加密各自的贡献。私有交付的机密性依赖于传输加密及门限假设。发生争议时可对照签名者承诺的摘要验证输出。
- 接收方验证身份密钥后，可离线解密同一主钥、链和身份下的密文。第 5 节分别给出加密、解密与在线提取的实测成本。

---

## 2. 授权作用域（`TkdIdentityScope`）

`TkdIdentityScope` 定义了以下作用域，其中应用作用域须在创世时单独启用。

| 作用域类型 | 规范身份前缀 | 谁可以加密？ | 谁有权提取解密密钥？ | 典型应用场景 |
| :--- | :--- | :--- | :--- | :--- |
| **`AccountPrivate`（账户私有域）** | `"chain:<chain_id>\|self:<AccountId>"` + `sub_identity` | 任何持有 `MPK` 的离线客户端（通常是用户自己的多台设备） | **仅限账户主人 `owner`**（凭 Passkey `COSE_Sign1` 签名授权；支持守护人社交恢复后找回） | Passkey 可恢复的加密云盘、跨设备端到端加密数据库密钥、确定性应用子密钥 |
| **`VerifiedDomain`（已核验域名 / 智能体域）** | `"chain:<chain_id>\|dacme:<identity_uri>"` | 任何持有 `MPK`、知道目标域名或智能体 URI 的发送方 | **仅限通过 `dACME` 多视角 DNS / `IdentityRegistry` 证明拥有该域名或 URI 控制权的账户** | 在服务器或 AI 智能体（`agent://...`、`https://...`）首次启动前向其安全投递启动机密 |
| **`TimeLock`（区块高度时间锁域）** | `"chain:<chain_id>\|timelock:<unlock_height>"` + `sub_identity` | 任何持有 `MPK` 的离线发送方 | 在 `height < unlock_height` 前**全宇宙无人可提取**；到达高度后**任何人均可免许可提取** | 按区块高度解锁的密封竞价、定时披露、失联开关 |
| **`TimeLockUnixSec`（UTC 物理时间锁域）** | `"chain:<chain_id>\|timelock-utc:<secs>"`（默认子身份 `"public"`） | 任何持有 `MPK` 的离线发送方（指向任意未来 Unix UTC 秒级时间戳，完全离线） | 在 BFT 终局时钟达到 `unlock_unix_secs * 1000` 前返回 `HTTP 425 Too Early`；到点后**任何人可免许可提取**（首次 `--public-tpk` 提取一次写死归档至链上，纯格载荷 `26,880 B`；`GET /chain/timelock/utc/{secs}` 在 JSON 与 CBOR 下均携带 `StateProofEnvelope`，单机 JSON 返回 `max-age=60` + `Vary: Accept`、单机 CBOR 返回 `max-age=31536000, immutable`，多机网关双格式均为 `immutable`） | 后量子 `tlock`、定时安全漏洞/新闻解禁、密封治理投票、UTC 定时揭盲 |
| **`AppStateGuarded`** | `chain:<chain_id>\|app:self:<AccountId>:<slug>:<instance>:<policy>` | 持有已验证活跃身份主钥公钥的发送方 | 经[可验证记录](verifiable-records-reference.zh-CN.md#条件密钥派生)读取守卫授权的申请人，限 Simplex 私有传输 | 团队文档 |
| **`BeaconRound`（共识强信标保留域）** | `"chain:<chain_id>\|beacon-round:<round>"`（默认子身份 `"seed"`） | 已认证 L1 验证者提交加密 32 B 随机熵种子 | **仅限共识内核自动结算**，采用确定性公开传输密钥对；外部用户交易直接拒绝（`TKD_RESERVED_BEACON_SCOPE`） | 跨签名子集结果恒定一致的后量子强随机信标（`StrongBeacon`） |

在 `VerifiedDomain` 下，账户身份使用 `rta://<AccountId>/...`，只允许对应账户提取密钥。更改 Base64URL 账户标识或路径的大小写都会改变派生输入。

[团队投票表](verifiable-records-reference.zh-CN.md#团队透明投票)和永久名册不能作为条件派生的目标或依赖。公开表决结论不包含解密授权。

启用[协议治理](verifiable-records-reference.zh-CN.md#协议治理)后，同团队正式提案行可作为具名活跃主钥的读取依赖。只有已执行的限定授权可授予指定受益人和以斜线分隔的前缀。释放前再次检查取消状态和紧急暂停。普通表态、选票和成员表不能授予访问权。

[密封投票](verifiable-records-reference.zh-CN.md#密封投票)使用活跃的具名 UTC 主钥、固定长度明文和既有公共身份。验证方绑定精确主钥及截止秒，解密后核对选票承诺。同秒另一把主钥的公共归档不能替代。

---

[组织测试配置](verifiable-records-reference.zh-CN.md#创世名录和固定模板)为审计记录保留 `chain:<chain_id>|app:sys:ra:audit-access:2:1`。仅允许具名身份主钥。子身份首段必须与获批的 RA slug 完全相同。

[PQ-Auth](verifiable-records-reference.zh-CN.md#pq-auth-设备登录与恢复)库使用号主的 `AccountPrivate` 作用域。新加密先验证身份目录，保留主钥 ID、类型化头部和完整密文。换机后验证信封，再向原主钥提交新生成的内联传输公钥。多次合法提取的密钥字节即使不同，解封所得载荷也相同。

## 3. 核心原理图解：为什么离线能加密、节点也偷看不到密钥？

无需啃读晦涩的格密码论文，只需顺着下面这张时序图看懂四个关键环节：

```mermaid
sequenceDiagram
    participant S as "发送方 (100% 离线)"
    participant C as "Rootance L1 共识链"
    participant K as "t-of-n rta-signer 委员会"
    participant R as "接收方 (客户端)"

    Note over S: 本地缓存公开主公钥 MPK = (rho_A, B)
    S->>S: "1. 哈希 (作用域, 身份名) -> 目标格向量 u_id"
    S->>R: "直接发送 FO-IBE 密文 (Offline, 0 RPC)"

    Note over R: 需要提取可复用的身份私钥 sk_id
    R->>R: "2. 本地生成一次性 RLWE-2048 传输密钥对 (tpk, tsk)"
    R->>C: "提交 DeriveTkdIdentityKey (scope, sub_id, tpk)"
    C->>K: "敲定链上授权订单"
    K->>K: "3. 不经意 SampleG + 用 tpk 盲化分片 (乐观 0-STARK；争议 58 查询 STARK)"
    K->>R: "返回聚合密态份额 AggregatedEncryptedTkdShare"
    R->>R: "4. 用 tsk 本地解盲，并检验 [A_0 | B] sk_id == u_id (mod Q)"
    R->>R: "5. 本地校验并解密密文"
```

### 3.1 格陷门“单向锁”：验证只需一次乘法，反解必须凑齐委员会

`PQ-TKD` 工作在模 30-bit NTT 友好素数 $Q = 2^{30} - 2^{18} + 1 = 1{,}073{,}479{,}681$ 的 256 次多项式环 $R_Q = \mathbb{Z}_Q[X]/(X^{256}+1)$ 上：

1. **公开主公钥 `MPK = (rho_A, B)`**：定义了一个维度为 $6 \times 42$ 的公开格矩阵 $[A_0 \mid B]$（参数 $k = 6, m_0 = 12, m_1 = 30$）。
2. **身份目标向量 $\mathbf{u}_{\mathsf{id}}$**：任意带作用域的身份字符串通过 `SHAKE256` 确定性映射为 6 个多项式组成的目标向量 $\mathbf{u}_{\mathsf{id}} \in R_Q^6$。
3. **身份私钥 $\mathbf{sk}_{\mathsf{id}}$**：是由 42 个**短系数**多项式组成的向量（校准参数 $\sigma_{\text{pre}} = 64{,}000$，每个系数满足 $\|\mathbf{sk}_{\mathsf{id}}\|_\infty \le \beta_{\text{sk}} = 480{,}000$（$7.5\sigma$）且 $\|\mathbf{sk}_{\mathsf{id}}\|_2^2 \le 48{,}850{,}000{,}000{,}000$），且恰好满足线性同余方程：
   $$[A_0 \mid B] \cdot \mathbf{sk}_{\mathsf{id}} \equiv \mathbf{u}_{\mathsf{id}} \pmod Q$$

门限委员会可用 Micciancio–Peikert（Module-MP12）陷门份额联合采样短原像。第 5 节的 Core-SVP 数字是指定成本模型下的参数估计。协议级机密性还依赖采样、传输、组合和使用次数等假设。

### 3.2 发送方离线加密

因为目标向量 $\mathbf{u}_{\mathsf{id}}$ 完全由身份字符串哈希得到，发送方加密时**根本不需要联网查链**：

- 发送方使用带 Fujisaki–Okamoto（FO）重加密检查的 Dual-Regev 构造，面向主公钥和目标身份封装 256 位对称密钥，再对载荷执行认证加密。
- 接收方逐条校验 FO 重加密结果和认证标签，再交付明文。该具体构造在自适应选择密文模型下的完整证明仍待完成。
- 批量试解密时，候选密钥须来自同一主密钥。密文作用域和非空的接收者身份必须匹配。普通密文可将身份留空，注册信标种子须保留公开路由字段。只有唯一匹配时，Rust 接口才返回候选索引和明文。
- 紧凑密文的固定开销为 36,560 字节。64 字节明文编码后占 36,624 字节。使用对称棘轮时，初始密钥信封之后的一条 64 字节消息占 80 字节。

### 3.3 乐观路径 0-STARK 单轮盲化提取 + 争议按需 `KoalaBear` STARK 追责

如果签名委员会直接把 $\mathbf{sk}_{\mathsf{id}}$ 的明文碎片发到网上，任何帮忙转发消息的网关或验证节点都能把碎片拼起来偷看用户数据！

Rootance 用**“稠密三元传输公钥盲化 + 乐观代数自检 + 争议零知识证明”**兼顾了零窃密与低时延：

1. **一次性稠密三元 `RLWE-2048` 传输盲盒（`tpk`, `tsk`）**：接收方在本地生成一对基于 2048 次多项式环 $\mathbb{Z}_Q[Y]/(Y^{2048}+1)$ 的稠密三元分布（$P(\pm 1)=7/64$，经典 `188.3 bits` / 量子 `170.9 bits` Core-SVP，量子 ISD `> 539 bits`）临时抗量子传输密钥对，只把公钥 `tpk` 随有界预授权请求写入链上。
2. **主动安全不经意 `SampleG` + 乐观密态输出（正常路径 `0` STARK）**：每个 `rta-signer` 核验链上已终局授权与扰动池可用容量后，运行主动安全**不经意 `SampleG`** 协议（`sample_g_draws = 1`, $\sigma_G = 150$，绝不暴露单槽抽样值或陷门相关性），为每个槽位重新随机采样高次掩码多项式并用 `tpk` 加密分片返回。正常乐观路径**不生成任何 STARK 证明**；仅当私有 `tpk` 交付结果在链上遭遇挑战时，才按需触发 58 查询 Proven Johnson-Bound `KoalaBear` 争议 STARK，对照见证联署认证的逐签名者摘要追责罚没无效或偷换份额（超时关闭遵循静默免罚原则）。
3. **同态聚合**：利用 Ring-LWE 密文在模 $Q$ 下的加法同态性质，法定人数节点的加密碎片直接相加聚合成一份紧凑的 `AggregatedEncryptedTkdShare`：`8` 个打包 `u` 多项式（28 位模数切换，`7,168 B`）+ `84` 个打包 `v` 多项式（23 位模数切换，`61,824 B`）= **`68,992 B`**（较未压缩 30 位分片缩减 `21.9%`；单副本争议核验仍使用精确 30 位分片）。

公开信标与 UTC 时间锁的传输密钥由链标识、规范作用域和身份确定。节点最多缓存 64 组公开传输密钥，复用经过 NTT 变换的多项式。客户端随机生成的私有传输密钥不会进入此缓存。每次恢复身份密钥仍需完整代数校验。

### 3.4 客户端身份密钥校验与离线解密

接收方拿到聚合密文并用本地私钥 `tsk` 解开盲盒得到 $\mathbf{sk}_{\mathsf{id}}$ 后，**完全不需要信任网关或聚合节点**，只需在本地花几微秒检查代数等式与欧氏/无穷范数安全界：

1. **代数精确吻合**：$[A_0 \mid B] \cdot \mathbf{sk}_{\mathsf{id}} \equiv \mathbf{u}_{\mathsf{id}} \pmod Q$
2. **校准短范数安全界**：$\|\mathbf{sk}_{\mathsf{id}}\|_\infty \le 480{,}000$（$7.5\sigma$）及欧氏范数上限 $\|\mathbf{sk}_{\mathsf{id}}\|_2^2 \le 48{,}850{,}000{,}000{,}000$（`TKD_MAX_SK_L2_SQ`）

通过检查的密钥可离线复用于同一 MPK、链和身份。每条密文仍须单独完成 FO 重加密检查和标签验证，解密失败率与参数假设见第 7 节。针对需要全网公开广播的场景（`BeaconRound` 共识强随机信标与 `TimeLockUnixSec` 公共 UTC 时间锁归档），`derive_public_transport_keypair(chain_id, scope, identity)` 从公开参数确定性导出 `(tpk_pub, tsk_pub)`，使所有 L1 节点可在不改动任何 L2 `rta-signer` 密钥库或 `TkdExtractShareAir` 电路的前提下链上一致解盲并校验同一份 `AggregatedEncryptedTkdShare`，并通过 20-bit 偏移二进制 `PackedTkdIdentityKeyV3` 将 42 个多项式无损压缩至 `26,880 B`。

---

## 4. 委员会换届、多主密钥目录与长期时间锁

委员会换届可保留主密钥的加密材料；在归档前，密文解封仍取决于原主密钥是否处于可提取状态、在线持有人、剩余额度和可用槽位。在启用专用信标创世策略的签名 Simplex 链上，一次性批次优先；未覆盖轮次使用覆盖本轮的在役信标主密钥（目录缺口回退至 `K₀`），单机模拟器使用 `K₀`。

Rootance 的核心生命周期保障如下：

- **公钥不变的动态重分享**：委员会发生 `(t, n) -> (t', n')` 换届时，主公钥 **`MPK = (rho_A, B)` 逐比特保持不变**。每把仍有维护与终身额度的在役主密钥在交接前必须发布并通过公开自测派生核验。
- **终身授权上限**：Protocol 21 按每把主密钥终身累计至多 **1,048,576 次授权**，补池与换届均不重置累计用量。
- **有界链上多主密钥目录与 30 年长周期时间锁**：L1 最多同时维护 **16 把在役主密钥**（共享创世 `rho_A`），支持委员会背书注册、状态迁移（`Active -> ExtractOnly -> Retired`）与原子跨届批量交接。长周期 UTC 主密钥支持最长 **30 年**分层公共时间锁脉冲（`<1` 年 `600 s`、`1–5` 年 `3,600 s`、`5–30` 年 `86,400 s`）、共享重试池、按主密钥隔离的归档及离线目录验证（`rta-cli tkd verify-key`）。周期性 `StrongBeacon` 轮次可切至专用一次性门限 RLWE-PKE 批次，消耗 **0 次** MP12 陷门授权。
- **预登记传输公钥与定向预约**：客户端可预登记可复用传输公钥（`register-tpk`，`1..=12` 个 30 天周期；全局上限 **`1,024`**、单账户上限 **`16`**），并为精确秒级 UTC 时间锁预约定向提取窗口（`reserve-use`，`1..=36` 个周期；每组 `(主密钥, 账户)` 上限 **`8` 槽**），过期条目按块增量回收。
- **容错阈值与离线检查**：L1、DKG、重分享与补池要求 `4 <= n <= 31`、`2f + 1 <= t <= n - f` 且 `t <= 21`（`f = floor((n-1)/3)`），使在线 `SampleG` 覆盖完整 BFT 容错预算 `f`。运维须留意被动密钥库保密边界：在 `9-of-13` 配置下，若 **`f + 1 = 5` 个节点**的本地加密密钥库同时泄露（低于在线门限 `t = 9`），即可重构预处理掩码。仪式阶段节点按最多 22 槽分批执行锚点 STARK 检查（30 次查询），正常在线提取保持免证明（争议路径使用 58 次查询 STARK）。
- **在线预计算加速**：空闲且连通验证者时，签名节点每次预备 8 个与身份无关的槽位（内存中最多保留 32 个热槽位），名册内任意满足门限人数的子集均可取用，使在线 `SampleG` 交互压至 **≤ 20 次交换**加一次最终摘要确认。冷启动或名册变更时回退为在线生成。

底层仪式校验方程、CBOR 字段键位、签名域标签及补池运维步骤详见 [21 步门限协议规范（`#pool-replenish`）](threshold-protocol-21.zh-CN.md#pool-replenish)与 [API 参考](api-reference.md)。

## 5. 核心参数与性能速查表

| 指标 / 参数 | Rootance 当前实现规格 | 说明 |
| :--- | :--- | :--- |
| **底层格密码构造** | Module-MP12 Gadget 陷门 + Dual-Regev FO-IBE | 多项式环 $R_Q = \mathbb{Z}_Q[X]/(X^{256}+1)$，$Q = 2^{30}-2^{18}+1 < p_{\text{KB}}$ |
| **矩阵维度与范数界** | $(k, m_0, m_1) = (6, 12, 30)$, $b=64, \ell=5$ | $\mathbf{sk}_{\mathsf{id}} = 42$ 个多项式（20-bit 紧凑打包纯格载荷 `26,880 B`）· `68,992 B` 聚合 28/23 位传输分片 · $\sigma_G = 150, \sigma_{\text{pre}} = 64{,}000, \beta_{\text{sk}} = 480{,}000$ |
| **格密码安全强度（Core-SVP）** | MPK 与 FO-IBE `148.0b / 134.4b` · 稠密 `tpk` `188.3b / 170.9b` | 主公钥 `MPK`、离线 FO-IBE 密文与稠密三元 `RLWE-2048` 传输盲化强度 |
| **离线加密 / 解密** | **51.64 / 59.36 µs** | 64 字节明文，复用已验证公钥，M1 Pro、仓库 test 配置。每批 256 次，共 15 批，报告批均耗时的中位数。[历史测量数据](research/pq-tkd/README.md#published-measurements) |
| **争议提取证明（`TkdExtractShareAir`）** | `112 列 × 4,096 行`（`KoalaBear` 5 次扩域，`58` 次 FRI 查询） | 乐观正常路径 `0` STARK；争议裁决按需触发（**Proven Johnson 界 `131.70 bits`** / 猜想口径 `134.12 bits`） |
| **提取费用与上限** | 链上按单实施有界授权配额控制 | 每把主钥终身最多 1,048,576 次授权，本地解密不计入 |

### 9-of-13 单笔提取基准

在四个独立进程中各运行两笔本地 9/13 订单，平衡模拟 RTT 的先后顺序。2 ms 和 10 ms 下，已准备订单至客户端恢复的中位数为 **213.1 ms** 和 **469.9 ms**，均为 25 轮。逐单计入准备时间后的中位数为 5.205 s 和 5.692 s。计时排除真实网络、持久化和终局。[分段计时归档](research/pq-tkd/README.md#published-measurements)

最终 CLI 提交 `34b18993a7bd` 的独立复跑中，64 B 热加密和热解密为 51.94 / 59.69 µs，模拟 RTT 为 2 / 10 ms 时已准备订单至客户端的中位数为 372.6 / 648.7 ms。[复跑数据归档](research/pq-tkd/README.md#published-measurements)

下表保留此前在同一台 Apple Silicon 主机上以 release 构建交替运行三次的中位数。每轮同步交换注入一次延迟。计时包含不经意采样、九份签名贡献、一次见证聚合和客户端解密。基线使用原先的签名全包中转。新路径只转发目标密文。测试使用进程内通道，未模拟链上终局、验证者请求、磁盘、TCP 握手、带宽或 Mesh 末次确认。

| 模拟 RTT | 基线 155 轮 | 已准备 25 轮 | 在线加速 | 含本次预计算 |
| --- | ---: | ---: | ---: | ---: |
| 2 ms | 6.761 s | 207 ms | 32.7× | 4.768 s |
| 10 ms | 8.538 s | 468 ms | 18.2× | 4.926 s |

每份预计算只能用一次，表中的在线加速不能用于估算持续吞吐。独立的 3-of-5 单槽补池测试使用优化测试构建，重新打开密钥库后，重算因子耗时 72.80 秒，复用因子耗时 3.71 秒，每条路径各一次。可分别复测当前提取和补池。

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p rta-core --lib sample_g_order_latency -- --ignored --test-threads=1 --nocapture
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p rta-mpc --lib cached_epoch_factor_refills -- --test-threads=1 --nocapture
```

---

## 6. 一分钟命令行动手实操与多主密钥工作流

启动本地 `rta-core` 开发节点后，使用适合 16 GB 内存开发机的 `--profile ci` 构建即可在一分钟内走完“拉取 `MPK` → 离线加密 → 盲化提取密钥 → 本地自检并离线解密”的完整闭环：

```bash
# 0. 使用快速 CI 配置编译
cargo build --profile ci -p rta-core -p rta-cli

# 1. 在终端 1 启动本地单机开发节点（默认监听 127.0.0.1:18880）
./target/ci/rta-core --serve --dev-single-host-direct-sign --dev --data-dir /tmp/rta-dev

# 2. 在终端 2 创建并注册后量子 ML-DSA-65 本地测试账户
./target/ci/rta-cli keygen --alg mldsa65 --out /tmp/alice.json
./target/ci/rta-cli faucet --key /tmp/alice.json --pq-lock

# 3. 一次性保存全网主公钥 MPK，随后即可 100% 本地离线加密！
ALICE_ID=$(python3 -c 'import json; print(json.load(open("/tmp/alice.json"))["account_id"])')
curl -s http://127.0.0.1:18880/pki/tkd/mpk -o /tmp/mpk.json

./target/ci/rta-cli tkd encrypt \
  --mpk /tmp/mpk.json \
  --scope-account "$ALICE_ID" \
  --suffix "vault/notes" \
  --message "来自后量子离线身份加密的机密消息！" \
  --out /tmp/cipher.json

# 4. 生成一次性 RLWE-2048 传输密钥对，盲化提取一次身份私钥并完成本地代数自检（默认纯 JSON；纯 CBOR 可加 `--format cbor` 并使用 `.cbor` 后缀）
./target/ci/rta-cli tkd keygen-tpk --out-tpk /tmp/tpk.json --out-tsk /tmp/tsk.json
./target/ci/rta-cli tkd extract-key \
  --key /tmp/alice.json \
  --mpk /tmp/mpk.json \
  --scope-account "$ALICE_ID" \
  --suffix "vault/notes" \
  --tpk /tmp/tpk.json \
  --tsk /tmp/tsk.json \
  --out /tmp/sk_id.json

# 5. 用已验证的身份密钥在本地解密。
./target/ci/rta-cli tkd decrypt \
  --mpk /tmp/mpk.json \
  --sk-id /tmp/sk_id.json \
  --ct /tmp/cipher.json

# 6. 后量子公共 UTC 时间锁（纯 CBOR `--format cbor` + `0x51` 类型化 `--envelope` 示例）
curl -s -H "Accept: application/cbor" http://127.0.0.1:18880/pki/tkd/mpk -o /tmp/mpk.cbor
./target/ci/rta-cli keygen --format cbor --alg mldsa65 --out /tmp/alice.cbor
./target/ci/rta-cli faucet --format cbor --key /tmp/alice.cbor --pq-lock
UNLOCK_UTC=$(($(date +%s) + 2))
./target/ci/rta-cli tkd timelock-encrypt --format cbor \
  --mpk /tmp/mpk.cbor \
  --chain-id rta-sovereign-devnet-5 \
  --unlock-utc "$UNLOCK_UTC" \
  --message "定时解禁的后量子安全公告！" \
  --envelope --out /tmp/timelock_ct.cbor
sleep 3
./target/ci/rta-cli tkd extract-key --format cbor \
  --key /tmp/alice.cbor \
  --mpk /tmp/mpk.cbor \
  --scope-timelock-utc "$UNLOCK_UTC" \
  --public-tpk \
  --out /tmp/timelock_sk.cbor
./target/ci/rta-cli tkd timelock-decrypt --format cbor \
  --mpk /tmp/mpk.cbor \
  --chain-id rta-sovereign-devnet-5 --ct /tmp/timelock_ct.cbor
```

### 多主密钥目录、`0x51` 规范信封与多机工作流

- **认证主公钥与规范信封**：用 `rta-cli tkd verify-key` 校验主密钥（对已注册 UTC 主钥加 `--record-out master.cbor`）。向 `tkd encrypt`、`decrypt`、`timelock-encrypt` 传入 `--envelope --mpk <文件> --chain-id <链>` 可启用规范 27 位 CBOR 信封（传入 `--master-key-id <64hex>` 或 `--master-record <文件>` 同样启用该格式并核对状态、用途和覆盖范围）。默认保留精确秒，加 `--public-pulse` 按已认证主钥的网格（`600 s`、`3,600 s`、`86,400 s`）对齐。
- **格式一致性与幂等重试**：`rta-cli` 默认输出 JSON（`.json`），加 `--format cbor` 则全程使用纯二进制 CBOR（`.cbor`），请勿在同一条工作流中混用两种格式。单机 `extract-key` 与 `derive` 最长等待 240 秒并自动携带载荷派生的 `Idempotency-Key`（连接出错或 `502`–`504` 时重发一次）；加 `--async` 改为异步轮询。

```sh
# 1. 使用带外获取的链标识、主钥 ID、最低可信高度与共识公钥摘要校验 K₀
./target/ci/rta-cli tkd verify-key --chain-id "$CHAIN" --key-id "$K0" --min-height "$HEIGHT" --consensus-pk-digest "$PIN" --out mpk.json

# 2. 通过多机网关发起公共 UTC 提取订单（私有身份请改用 --tpk 或 --tpk-id）
./target/ci/rta-cli tkd request-key --url "$GATEWAY" --key alice.json --mpk mpk.json \
  --master-key-id "$K" --scope-timelock-utc "$UTC" --public-tpk

# 3. 导出已核验的交付回执并在本地离线恢复私有身份密钥
./target/ci/rta-cli threshold status --url "$GATEWAY" --call-id "$CALL" --chain-id "$CHAIN" \
  --validator-keys validators.json --delivery-out delivery.json --aggregate-out agg.json
./target/ci/rta-cli tkd recover-key --mpk mpk.json --tsk tsk.json --delivery delivery.json \
  --validator-keys validators.json --chain-id "$CHAIN" --call-id "$CALL" \
  --scope "$CANONICAL_SCOPE" --identity "$IDENTITY" --out identity.json
```

`register-tpk` 终局后，`request-key` 可传入 `--tpk-id <hex>`（单机 `extract-key` / `derive` 使用该句柄时还需搭配 `--tsk <文件>` 与结构化作用域）。关于早期 17 位舍入失败与 30 位编码界的研究背景，参见 [中文论文](research/pq-tkd/paper.zh-CN.md) 与 [复现资料](research/pq-tkd/README.md)；当前 27 位确定性舍入误差的形式化上界仍待主网前完成。

### 核心代码模块地图

| 代码路径 | 职责说明 |
| :--- | :--- |
| [`crates/rta-core/src/pq_tkd.rs`](../crates/rta-core/src/pq_tkd.rs) | Module-MP12 格陷门、`CachedA0` 共享 `rho_A`、SIMD（`NEON`/`AVX2`）NTT/`CBD_4`/`6×7` 蒙哥马利点积、`TkdIdentityScope`、Dual-Regev FO-IBE 离线加解密、`RLWE-2048` 传输层盲化与客户端代数自检 |
| [`crates/rta-core/src/pq_tkd/`](../crates/rta-core/src/pq_tkd/) | 规范 `0x51` 信封编解码（`envelope.rs`）、多主密钥生命周期与 30 年分层 `UtcLong` 预算（`lifecycle.rs`）及钉扎客户端密钥目录（`directory.rs`） |
| [`crates/rta-core/src/beacon_pke.rs`](../crates/rta-core/src/beacon_pke.rs) | 批量一次性门限 RLWE-PKE（`Q_MLDSA, k=6, CBD_4`、`4.7 KiB` 密文、`208.2b/188.9b` Core-SVP、0% 解密失败率），将 `StrongBeacon` 与 MP12 陷门额度彻底解耦 |
| [`crates/rta-core/src/mp12_mpc.rs`](../crates/rta-core/src/mp12_mpc.rs) | 主动安全不经意 `SampleG`（`sample_g_draws = 1`）与 MAC 保护的密态综合征投影 |
| [`crates/rta-mpc/src/tkd_trapdoor_dkg.rs`](../crates/rta-mpc/src/tkd_trapdoor_dkg.rs) | 基于 Schur 补的分布式格陷门生成、扰动池续池与 `MPK` 不变的动态 `t-of-n` 委员会重分享 |
| [`crates/rta-core/src/tkd_protocol.rs`](../crates/rta-core/src/tkd_protocol.rs) | 门限提取会话状态机（发送方离线加密与后续离线解密恒为 `0 Gas`、单次可复用密钥提取消耗 `50 Gas`）、`TkdSelfTestAttestation` 激活自检、密态份额聚合与 `28 天`冷却 `L2` 欺诈质押罚没（`50%` `SLASH_BPS_SIGNING_FRAUD`） |
| [`crates/rta-zk/src/tkd_share.rs`](../crates/rta-zk/src/tkd_share.rs) | `112 × 4,096` Plonky3 `KoalaBear` `TkdExtractShareAir`（`58` 查询 Proven Johnson-Bound 争议证明电路） |

补池或换届终局后，即使无引用槽位分块暂时删不掉，签名者也能启用新状态。检查点同时清理在该高度到期的旧 K0 记录。私有争议输入另有持久化删除队列。新届次提交后若删除失败，worker 会报告清理待完成，重试成功后再确认就绪。[签名者存储与恢复](storage-architecture-rfc.zh-CN.md#recovery-of-imported-tkd-masters)

在 Apple M1 Pro 上以 test 配置复测提交 9e2e1b1，回放 4,096 帧 WAL 的重开耗时为 16.37 ms，含一份争议证明归档的三主钥换届耗时为 4.066 s。两项各测一次。另起七个独立进程复测 WAL 重开，中位数为 1.81 ms，范围为 1.59 至 11.43 ms。 [工作进程复测记录](research/pq-tkd/README.md#worker-maintenance-repeat)

---

## 7. 当前原型边界与主网上线安全门禁

Rootance 如实披露主网上线前置条件（项目当前处于测试网前活跃开发阶段，线上协议、存储 Schema 与签名密钥库等内部版本号将在公开测试网启动时统一重置为 `1`）：

1. **单机联调模拟器与多机密钥库隔离边界**：`rta-core --serve --dev-single-host-direct-sign --dev` 会从本地 `genesis_seed` 确定性派生测试密钥，仅供本地快速开发仿真；非仿真环境必须使用具备 `Argon2id` 加密密钥库（`--passphrase-file`）的独立多机 `rta-signer` 节点及无发牌方分布式陷门 DKG（`rta_mpc::tkd_trapdoor_dkg`）。
2. **STARK 双口径可靠性说明**：换届重分享证明（`ReshareDealAir` / `ReshareAccAir`，`>= 129.1 bits`）与争议按需触发的 `TkdExtractShareAir`（**`131.70 bits` 无条件 Proven Johnson-Bound** / `134.12 bits` 猜想口径）均统一升级为 `58` 次 FRI 查询（`log_blowup = 4`, `16-bit` PoW）。
3. **外部独立密码学审计与内存压测**：主动敌手模型下不经意 `SampleG` 多查询分布分析、全合法原像集合的解密失败率（`DFR`）形式化论证、`TkdExtractShareAir` 约束完备性审计以及大批量离线 DKG/扰动池内存峰值实测，均须在主网上线前独立完成。`scripts/verify_lattice_security.py` 中 27 位密文与 28/23 位传输分片的噪声裕量基于独立、中心化舍入误差模型，实际确定性模数切换误差的上界仍待证明。
