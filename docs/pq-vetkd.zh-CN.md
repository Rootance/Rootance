# `PQ-vetKD`：后量子门限密钥派生与离线身份加密指南（通俗读本）

> **语言**: [English](pq-vetkd.md) | 简体中文 · **关联文档**: [主密钥托管通俗科普](master-key-custody-explained.zh-CN.md) · [技术白皮书](whitepaper.zh-CN.md) · [门限签名 ML-DSA-65 指南](threshold-mldsa65.zh-CN.md) · [MTC 证书指南](merkle-tree-certificates.zh-CN.md) · [可信时间与随机信标指南](trusted-time-and-randomness-beacon.zh-CN.md) · [协议蓝图](blueprint.zh-CN.md) · [AccountId 规范](account-id-design.zh-CN.md) · [用户与开发者指南](user-guide.zh-CN.md)

本文面向应用开发者与普通技术读者，通俗讲解 Rootance 的 **`PQ-vetKD`**（*Post-Quantum Verifiably Encrypted Threshold Key Derivation*，后量子可验证加密门限密钥派生）子系统：它解决了什么真实痛点、为什么连参与计算的节点都偷看不到你的密钥，以及如何在应用里直接使用它。

---

## 多主钥研究与可用范围

[中文论文](research/pq-vetkd/paper.zh-CN.md)与[复现资料](research/pq-vetkd/README.md)给出了先前参数下 17 位舍入的 1,024 组配对试验，所有种子均恢复失败。当前显式主钥信封采用 27 位模数切换系数和 8 位标量多项式。按用途固定的半开区间可以有间隔，代际递增且区间不重叠。落入缺口返回 `MASTER_NOT_READY`。终局目录认证 K₀ 和已注册主钥。签名节点从同一终局状态根核验订单、指定主钥、成对承诺和委员会。早期注册记录须具备经认证的成对承诺才能处理在线提取。

CLI 的 `vetkd encrypt` 和 `vetkd decrypt` 可同时选用 `--envelope --mpk <文件> --chain-id <链>`。新信封使用规范 CBOR，加密时必须给出结构化作用域。两种密文容器均采用当前 27 位系数编码。`timelock-encrypt --public-pulse` 采用已认证主钥记录的网格，分层长期主钥依次使用 600 秒、1 小时和 1 天。使用 `verify-key --record-out` 导出的 `--master-record`，或用 `--legacy-k0` 选择原网格，未传参数时保留精确秒。公共 UTC 的 `extract-key` 默认通过 K₀ 和确定性引用提交，无需上传传输公钥。私密身份必须使用自有传输密钥。

对 UTC 文件，`vetkd timelock-encrypt --envelope` 输出规范 CBOR。也可指定 `--master-key-id <64个十六进制字符>` 选择同一格式，并校验主钥标识与本地公钥一致。请提供独立认证过的 `--mpk` 和预期的 `--chain-id`。`timelock-decrypt` 自动识别信封，核对链、主钥及 UTC 作用域后，为公共身份查询 `/chain/timelock/utc/{secs}?key_id={K}`。离线解密或使用自定义后缀时须提供 `--key`。显式要求信封或主钥标识时拒绝旧密文。省略这两个选项时，加密沿用旧格式，解密也接受旧 JSON 和 CBOR。

单机节点的目录可通过下面的命令校验。链标识、预期 K₀、最低可信高度及共识公钥摘要应由独立渠道获得。`rta-cli` 面向人机交互默认使用同构 JSON（`.json`），同时完整支持纯二进制 CBOR（`--format cbor` / `.cbor`），同一条工作流应统一选用其中一种格式，不要混用 `.json` 与 `.cbor` 产物。

```sh
rta-cli vetkd verify-key --chain-id "$CHAIN" --key-id "$K0" --min-height "$HEIGHT" --consensus-pk-digest "$PIN" --out mpk.json
```

通过多机网关发起公共 UTC 提取时，先取得认证主公钥，再由付款账户签署订单。私密身份使用本地生成的传输密钥对及 `--tpk`。网关先返回交易受理结果，公共密钥在交付终局后按 K 和 UTC 秒归档。

```sh
rta-cli vetkd request-key --url "$GATEWAY" --key alice.json --mpk mpk.json \
  --master-key-id "$K" --scope-timelock-utc "$UTC" --public-tpk
```

对私密身份，使用已终局的调用编号导出已核验交付证明（`ThresholdStatusResponse`）。`rta-cli` 内置零依赖离线终局与 QMDB 状态证明核验（无需额外部署 `rta-validator`），再用原作用域、主公钥和传输私钥在本地恢复并校验：

```sh
rta-cli threshold status --url "$GATEWAY" --call-id "$CALL" --chain-id "$CHAIN" \
  --validator-keys validators.json --delivery-out delivery.json \
  --aggregate-out agg.json
rta-cli vetkd recover-key --mpk mpk.json --tsk tsk.json --delivery delivery.json \
  --validator-keys validators.json --chain-id "$CHAIN" --call-id "$CALL" \
  --scope "$CANONICAL_SCOPE" --identity "$IDENTITY" --out identity.json
```

若选用纯二进制 CBOR 工作流，只需统一加上 `--format cbor` 并将产物后缀改为 `.cbor`。`ThresholdStatusResponse`（`delivery.json` 或 `delivery.cbor`）内含三层终局证明（`Landmark`、`Stark` 或 `Mldsa65`）与 QMDB 状态证明。接收方独立提供链 ID、调用号和可信验证者公钥，核验后按原交付届次的 K、门限和成员数恢复。`--aggregate-out` 可省略。旧回执用 `--agg-share` 配合原届次的可信 MPK，不能从聚合份额数推断门限。原始聚合份额不含回执证明，因此指定回执信任锚或 `--call-id` 时须使用 `--delivery`。

对已注册 UTC 主钥，保存 `verify-key --record-out master.cbor` 的认证记录并传给 `timelock-encrypt --master-record master.cbor`。精确秒与脉冲模式都检查主钥状态、用途和最终秒数，窗口右端点属于下一窗口。仅凭裸 MPK 无法确认覆盖期。单机 `extract-key` 在派生前检查内联传输密钥文件的配对，显式私有作用域也发送 K。`register-tpk` 交易终局后，`request-key` 可传入 `--tpk-id <hex>`。单机 `extract-key` 或 `derive` 使用该句柄时，还需指定对应的 `--tsk <文件>` 和结构化作用域。公共 UTC 的密钥恢复、归档构造或原子结算失败时，不收取派生费。

`extract-key` 和旧版 `derive` 的收费 JWS POST 最多等待 240 秒。请求携带由载荷派生的 `Idempotency-Key`，连接出错或返回 `502`–`504` 时用同一幂等键重发一次；`--async` 改为异步提交并轮询结果。网关只在内存中保存任务，网关重启后丢失的响应仍无法确定是否已结算。

## 1. 现实痛点：开发者在“中心化托管”与“助记词裸奔”之间的两难

假设你正在开发一款端到端加密云笔记、AI 智能体机密保险箱、跨设备密码同步工具，或者一套密封竞价拍卖系统，今天通常会陷入两难：

- **方案 A —— 中心化云 KMS（如 AWS KMS / 托管 Vault）**：虽然支持权限策略与账号找回，**但主密钥捏在单一云厂商手里**，存在单点泄密、宕机或合规强制调取风险。
- **方案 B —— 纯本地助记词 / 本地私钥**：虽然去除了中心化托管，**但带来了三大死结**：
  1. 在对方上线生成并公布公钥之前，你没法提前给某个域名、服务或新设备加密发消息；
  2. 一旦本地设备遗失且未备份原始私钥，加密数据就永久报废；
  3. 根本无法实现**去信任的时间锁加密**（例如：“今天加密一份文件，规定在区块高度达到 `500,000` 时自动允许任何人解密，哪怕发送者早已离线”）。

**`PQ-vetKD` 提供了第三条路——抗量子门限身份加密（IBE）与盲化密钥派生**：

- 每把注册主钥有独立的公钥、门限陷门份额及终身提取额度。发送方选择覆盖目标作用域且通过认证的公钥。
- 持有主公钥和身份字符串即可离线加密，即使接收方尚未提取身份密钥。加密完全离线，无需任何网络 RPC 或客户端证明。
- 接收方发起一次授权提取请求。持有人执行不经意 SampleG，用接收方的传输公钥加密各自的贡献。私有交付的机密性依赖于传输加密及门限假设。发生争议时可对照签名者承诺的摘要验证输出。
- 接收方验证身份密钥后，可离线解密同一主钥、链和身份下的密文。第 5 节分别给出加密、解密与在线提取的实测成本。

---

## 2. 授权作用域（`VetKdIdentityScope`）

`VetKdIdentityScope` 定义了以下作用域，其中应用作用域须在创世时单独启用。

| 作用域类型 | 规范身份前缀 | 谁可以加密？ | 谁有权提取解密密钥？ | 典型应用场景 |
| :--- | :--- | :--- | :--- | :--- |
| **`AccountPrivate`（账户私有域）** | `"chain:<chain_id>\|self:<AccountId>"` + `sub_identity` | 任何持有 `MPK` 的离线客户端（通常是用户自己的多台设备） | **仅限账户主人 `owner`**（凭 Passkey `COSE_Sign1` 签名授权；支持守护人社交恢复后找回） | Passkey 可恢复的加密云盘、跨设备端到端加密数据库密钥、确定性应用子密钥 |
| **`VerifiedDomain`（已核验域名 / 智能体域）** | `"chain:<chain_id>\|dacme:<identity_uri>"` | 任何持有 `MPK`、知道目标域名或智能体 URI 的发送方 | **仅限通过 `dACME` 多视角 DNS / `IdentityRegistry` 证明拥有该域名或 URI 控制权的账户** | 在服务器或 AI 智能体（`agent://...`、`https://...`）首次启动前向其安全投递启动机密 |
| **`TimeLock`（区块高度时间锁域）** | `"chain:<chain_id>\|timelock:<unlock_height>"` + `sub_identity` | 任何持有 `MPK` 的离线发送方 | 在 `height < unlock_height` 前**全宇宙无人可提取**；到达高度后**任何人均可免许可提取** | 按区块高度解锁的密封竞价、定时披露、失联开关 |
| **`TimeLockUnixSec`（UTC 物理时间锁域）** | `"chain:<chain_id>\|timelock-utc:<secs>"`（默认子身份 `"public"`） | 任何持有 `MPK` 的离线发送方（指向任意未来 Unix UTC 秒级时间戳，完全离线） | 在 BFT 终局时钟达到 `unlock_unix_secs * 1000` 前返回 `HTTP 425 Too Early`；到点后**任何人可免许可提取**（首次 `--public-tpk` 提取一次写死归档入 `NS_BEACON`，纯格载荷 `26,880 B`；`GET /chain/timelock/utc/{secs}` 返回 JSON 带 `Cache-Control: public, max-age=60` + `Vary: Accept`，含状态证明的 CBOR `?format=cbor` 带 `Cache-Control: public, max-age=31536000, immutable`） | 后量子 `tlock`、定时安全漏洞/新闻解禁、密封治理投票、UTC 定时揭盲 |
| **`AppStateGuarded`** | `chain:<chain_id>\|app:self:<AccountId>:<slug>:<instance>:<policy>` | 持有已验证活跃身份主钥公钥的发送方 | 经[QVSP](qvsp-reference.zh-CN.md#条件密钥派生)读取守卫授权的申请人，限 Simplex 私有传输 | 团队文档 |
| **`BeaconRound`（共识强信标保留域）** | `"chain:<chain_id>\|beacon-round:<round>"`（默认子身份 `"seed"`） | 已认证 L1 验证者（`beacon_l1_validators`，质押 `>= 10 QTN`）向 `NS_BEACON_BUF` 提交加密 32 B 随机熵种子 | **仅限共识内核自动触发（`0 Gas`）**，采用确定性公开传输密钥对 `tpk_pub`（`derive_public_transport_keypair`）；外部用户交易直接拒绝（`VETKD_RESERVED_BEACON_SCOPE`） | 跨签名子集结果恒定一致的后量子强随机信标（`StrongBeacon`） |

在 `VerifiedDomain` 下，账户身份使用 `rta://<AccountId>/...`，只允许对应账户提取密钥。更改 Base64URL 账户标识或路径的大小写都会改变派生输入。

[团队投票表](qvsp-reference.zh-CN.md#团队透明投票)和永久名册不能作为条件派生的目标或依赖。公开表决结论不包含解密授权。

启用[协议治理](qvsp-reference.zh-CN.md#协议治理)后，同团队正式提案行可作为具名活跃主钥的读取依赖。只有已执行的限定授权可授予指定受益人和以斜线分隔的前缀。释放前再次检查取消状态和紧急暂停。普通表态、选票和成员表不能授予访问权。

[密封投票](qvsp-reference.zh-CN.md#密封投票)使用活跃的具名 UTC 主钥、固定长度明文和既有公共身份。验证方绑定精确主钥及截止秒，解密后核对选票承诺。同秒另一把主钥的公共归档不能替代。

---

[组织测试配置](qvsp-reference.zh-CN.md#创世名录和固定模板)为审计记录保留 `chain:<chain_id>|app:sys:ra:audit-access:2:1`。仅允许具名身份主钥。子身份首段必须与获批的 RA slug 完全相同。

[PQ-II](qvsp-reference.zh-CN.md#pq-ii-设备登录与恢复)库使用号主的 `AccountPrivate` 作用域。新加密先验证身份目录，保留主钥 ID、类型化头部和完整密文。换机后验证信封，再向原主钥提交新生成的内联传输公钥。多次合法提取的密钥字节即使不同，解封所得载荷也相同。

## 3. 核心原理图解：为什么离线能加密、节点也偷看不到密钥？

无需啃读晦涩的格密码论文，只需顺着下面这张时序图看懂四个关键环节：

```mermaid
sequenceDiagram
    participant S as "发送方 (100% 离线)"
    participant C as "QTN L1 共识链"
    participant K as "t-of-n rta-signer 委员会"
    participant R as "接收方 (客户端)"

    Note over S: 本地缓存公开主公钥 MPK = (rho_A, B)
    S->>S: "1. 哈希 (作用域, 身份名) -> 目标格向量 u_id"
    S->>R: "直接发送 FO-IBE 密文 (Offline, 0 RPC)"

    Note over R: 需要提取可复用的身份私钥 sk_id
    R->>R: "2. 本地生成一次性 RLWE-2048 传输密钥对 (tpk, tsk)"
    R->>C: "提交 DeriveVetKdIdentityKey (scope, sub_id, tpk)"
    C->>K: "敲定链上授权订单"
    K->>K: "3. 不经意 SampleG + 用 tpk 盲化分片 (乐观 0-STARK；争议 58 查询 STARK)"
    K->>R: "返回聚合密态份额 AggregatedEncryptedVetKdShare"
    R->>R: "4. 用 tsk 本地解盲，并检验 [A_0 | B] sk_id == u_id (mod Q)"
    R->>R: "5. 本地校验并解密密文"
```

### 3.1 格陷门“单向锁”：验证只需一次乘法，反解必须凑齐委员会

`PQ-vetKD` 工作在模 30-bit NTT 友好素数 $Q = 2^{30} - 2^{18} + 1 = 1{,}073{,}479{,}681$ 的 256 次多项式环 $R_Q = \mathbb{Z}_Q[X]/(X^{256}+1)$ 上：

1. **公开主公钥 `MPK = (rho_A, B)`**：定义了一个维度为 $6 \times 42$ 的公开格矩阵 $[A_0 \mid B]$（参数 $k = 6, m_0 = 12, m_1 = 30$）。
2. **身份目标向量 $\mathbf{u}_{\mathsf{id}}$**：任意带作用域的身份字符串通过 `SHAKE256` 确定性映射为 6 个多项式组成的目标向量 $\mathbf{u}_{\mathsf{id}} \in R_Q^6$。
3. **身份私钥 $\mathbf{sk}_{\mathsf{id}}$**：是由 42 个**短系数**多项式组成的向量（校准参数 $\sigma_{\text{pre}} = 64{,}000$，每个系数满足 $\|\mathbf{sk}_{\mathsf{id}}\|_\infty \le \beta_{\text{sk}} = 480{,}000$（$7.5\sigma$）且 $\|\mathbf{sk}_{\mathsf{id}}\|_2^2 \le 48{,}850{,}000{,}000{,}000$），且恰好满足线性同余方程：
   $$[A_0 \mid B] \cdot \mathbf{sk}_{\mathsf{id}} \equiv \mathbf{u}_{\mathsf{id}} \pmod Q$$

门限委员会可用 Micciancio–Peikert（Module-MP12）陷门份额联合采样短原像。第 5 节的 Core-SVP 数字是指定成本模型下的参数估计。协议级机密性还依赖采样、传输、组合和使用次数等假设。

### 3.2 发送方离线加密

因为目标向量 $\mathbf{u}_{\mathsf{id}}$ 完全由身份字符串哈希得到，发送方加密时**根本不需要联网查链**：

- 发送方使用带 Fujisaki–Okamoto（FO）重加密检查的 Dual-Regev 构造，面向主公钥和目标身份封装 256 位对称密钥，再对载荷执行认证加密。
- 接收方逐条校验 FO 重加密结果和认证标签，再交付明文。该具体构造在自适应选择密文模型下的完整证明仍待完成。
- 紧凑密文的固定开销为 36,560 字节。64 字节明文编码后占 36,624 字节。使用对称棘轮时，初始密钥信封之后的一条 64 字节消息占 80 字节。

### 3.3 乐观路径 0-STARK 单轮盲化提取 + 争议按需 `KoalaBear` STARK 追责

如果签名委员会直接把 $\mathbf{sk}_{\mathsf{id}}$ 的明文碎片发到网上，任何帮忙转发消息的网关或验证节点都能把碎片拼起来偷看用户数据！

Rootance 用**“稠密三元传输公钥盲化 + 乐观代数自检 + 争议零知识证明”**兼顾了零窃密与低时延：

1. **一次性稠密三元 `RLWE-2048` 传输盲盒（`tpk`, `tsk`）**：接收方在本地生成一对基于 2048 次多项式环 $\mathbb{Z}_Q[Y]/(Y^{2048}+1)$ 的稠密三元分布（$P(\pm 1)=7/64$，经典 `188.3 bits` / 量子 `170.9 bits` Core-SVP，量子 ISD `> 539 bits`）临时抗量子传输密钥对，只把公钥 `tpk` 写进链上请求（预付 `50 Gas`；未成交按每次已终局授权 10 Gas 扣费，新策略下最低扣 5 Gas）。
2. **主动安全不经意 `SampleG` + 乐观密态输出（正常路径 `0` STARK）**：每个 `rta-signer` 核验链上授权与扰动池容量界（`slot_id < capacity`，可通过 `ReplenishVetKdPerturbationPool` 链上续池）后，运行主动安全**不经意 `SampleG`** 协议（`crates/rta-core/src/mp12_mpc.rs`，`sample_g_draws = 1`, $\sigma_G = 150$，逐通道独立采样打开后折叠挑战，绝不暴露单槽 `SampleG` 抽样值或陷门相关性），并为每个槽位重新随机采样高次掩码多项式，随后用 `tpk` 加密分片返回。正常乐观路径**不生成任何 STARK 证明**；仅当私有 `tpk` 交付结果在链上遭遇挑战（`ChallengeDeliveredVetKd`）时，才按需触发 **`112 列 × 4,096 行` 的 `VetKdExtractShareAir` STARK**（`crates/rta-zk/src/vetkd_share.rs`，**`58` 次 FRI 查询**，无条件 Proven Johnson-Bound **`131.70 bits`** / 猜想口径 `134.12 bits`，单份证明的协议上限为 1 MiB），对照见证联署认证的逐签名者 `output_digests` 精准追责罚没无效或偷换份额并将 `paid_gas` 原路退回 `received_gas`（超时关闭 `FinalizeVetKdChallenge` 遵循静默免罚原则，仅在附带代数错误证明 `VetKdInvalidDeliveryProof` 时退回费用）。
3. **同态聚合**：利用 Ring-LWE 密文在模 $Q$ 下的加法同态性质，法定人数节点的加密碎片直接相加聚合成一份紧凑的 `AggregatedEncryptedVetKdShare`（仅含 `8` 个打包 `u` 多项式 + `84` 个打包 `v` 多项式）。

公开信标与 UTC 时间锁的传输密钥由链标识、规范作用域和身份确定。节点最多缓存 64 组公开传输密钥，复用经过 NTT 变换的多项式。客户端随机生成的私有传输密钥不会进入此缓存。每次恢复身份密钥仍需完整代数校验。

### 3.4 客户端身份密钥校验与离线解密

接收方拿到聚合密文并用本地私钥 `tsk` 解开盲盒得到 $\mathbf{sk}_{\mathsf{id}}$ 后，**完全不需要信任网关或聚合节点**，只需在本地花几微秒检查代数等式与欧氏/无穷范数安全界：

1. **代数精确吻合**：$[A_0 \mid B] \cdot \mathbf{sk}_{\mathsf{id}} \equiv \mathbf{u}_{\mathsf{id}} \pmod Q$
2. **校准短范数安全界**：$\|\mathbf{sk}_{\mathsf{id}}\|_\infty \le 480{,}000$（$7.5\sigma$）及欧氏范数上限 $\|\mathbf{sk}_{\mathsf{id}}\|_2^2 \le 48{,}850{,}000{,}000{,}000$（`VETKD_MAX_SK_L2_SQ`）

通过检查的密钥可离线复用于同一 MPK、链和身份。每条密文仍须单独完成 FO 重加密检查和标签验证，解密失败率与参数假设见第 7 节。针对需要全网公开广播的场景（`BeaconRound` 共识强随机信标与 `TimeLockUnixSec` 公共 UTC 时间锁归档），`derive_public_transport_keypair(chain_id, scope, identity)` 从公开参数确定性导出 `(tpk_pub, tsk_pub)`，使所有 L1 节点可在不改动任何 L2 `rta-signer` 密钥库或 `VetKdExtractShareAir` 电路的前提下链上一致解盲并校验同一份 `AggregatedEncryptedVetKdShare`，并通过 20-bit 偏移二进制 `PackedVetKdIdentityKeyV3` 将 42 个多项式无损压缩至 `26,880 B`。

---

## 4. 换届后的主钥与长期时间锁

委员会换届可保留加密材料。尚未归档的密文仍需要原主钥处于可提取状态、足够的在线持有人、剩余额度和可用槽位。期限规划不等于到期交付保证。在启用新版创世预算策略（`VetKdPolicy` 键 3 为真）的签名 Simplex 链上，一次性批次优先。没有批次覆盖时，信标选择覆盖本轮的在役 `Purpose::Beacon` 主钥，目录有缺口时使用 K₀。种子发布、五次尝试预留、授权和结算均使用同一 K。单机模拟器使用 K₀。

Rootance 从底层解决了这一寿命难题：

- 当委员会发生动态 `(t, n) \to (t', n')` 换届时（支持 `NodeId > 20`），成员通过 `ReshareDealAir` / `ReshareAccAir` 在模 $Q = 1{,}073{,}479{,}681$ 上对秘密陷门 $R$ 进行零膨胀重分享，**主公钥 `MPK = (rho_A, B)` 连 1 个比特都不会改变**。
- Protocol 21 按主钥终身累计至多 **1,048,576 次授权**（`threshold::MASTER_LIMIT`）。重分享与补池均不重置累计值。该策略本身不能证明多次采样的统计安全性。
- **有界链上多主密钥目录与 30 年长周期时间锁（`NS_VETKD_KEY`）**：为将数十年时间锁与高频身份业务从单把主密钥 `2^20` 上限中彻底解耦，L1 维护有界多主密钥目录（最多 `16` 把在役主密钥，共享创世 `rho_A` 仅 `72 KiB` `CachedA0` NTT 缓存与 `Arc<ByteBuf>` MPK 共享），通过委员会门限签名执行注册（`SystemOp::RegisterVetKdMaster`）、状态迁移（`Active -> ExtractOnly { sunset_height } -> Retired { retired_height }`，`SystemOp::TransitionVetKdMasterStatus`）与原子跨届批量交接（`SystemOp::CompleteVetKdBatchHandover` + 签名端 `rotate_scoped_masters_batch`）。长周期 UTC 主密钥（`Purpose::UtcLong { first_year, span_years: 1..=30, tiered }`）支持最长 **30 年**分层公共时间锁脉冲（`<1` 年 `600 s`、`1–5` 年 `3,600 s`、`5–30` 年 `86,400 s`）、共享重试预留池、按主密钥隔离的 `"TL2|"` 归档及零依赖轻客户端校验（`verify_vetkd_directory_json` / `verify_vetkd_master_json`、`rta-cli vetkd verify-key`）。同时，周期性 `StrongBeacon` 轮次可切至批量一次性门限 RLWE-PKE（`beacon_pke.rs`），**消耗 `0` 次** MP12 陷门主密钥提取额度。

各主密钥按纪元保存当前与已有用量的历史池容量（CBOR 键 12）。委员会换届后，注册暂停至交接完成。交接签名覆盖全部在役主密钥的新容量（键 54）。补池只改变当前纪元的容量。

L1、分布式建钥、重分享和补池统一要求 `4 ≤ n ≤ 31`、`2f + 1 ≤ t ≤ n − f` 且 `t ≤ 21`（其中 `f = floor((n−1)/3)`），从而保证离线预处理与在线 `SampleG`（`f_sample_g = floor((t−1)/2) ≥ f`）同时覆盖完整 BFT 拜占庭容错预算 `f`（例如 `4-of-7`、`7-of-13`、`9-of-10` 会被直接拒绝，须满足 `5-of-7`、`9-of-13`）。运维与安全建模须明确**被动密钥库泄露保密边界**（`mp12_passive_vault_breach_threshold(n, t) = f + 1`）：由于离线 Beaver 三元组低度掩码与扰动槽 `b_slot` 掩码采用 `f` 次多项式分享，在 `9-of-13` 标准配置下，活跃容错与主钥机密性容忍上限均为 `4`——一旦 **`5` 个（`f + 1`，低于在线提取门限 `t = 9`）节点的本地加密密钥库**同时泄露，攻击者即可重构 `b_slot` 并危及主陷门机密性。输入次数高于三元组次数时，两个乘法差值在打开前分别加入新鲜的零分享。

每位发牌人证明每个系数处于精确的 `[-round(6σ), round(6σ)]` 区间内（抑制 `f` 个恶意发牌人的尖峰叠加攻击，同时诚实节点本地重采样概率低于 `0.03%`），并证明每个向量的平方范数在标称二阶矩总和的 80% 到 120% 之间，上下界分别向下取整。每次合并至多四个槽位的校验，每槽两个分量分别受约束。以 64 为基数的逐位等式和有界有符号进位防止有限域回绕。参与方先检查分享多项式的次数，再用两倍离线次数的本地乘积批量核验比特和范数。发牌完成后，各方联合随机选择各向量独立的坐标排列与符号。这些检查无法证明发牌人按指定高斯分布独立采样。次数、范数、坐标随机排列与升阶校验分别使用 `MP12-GAUSSIAN-DEGREE-V3`、`MP12-GAUSSIAN-NORM-V3`、`MP12-GAUSSIAN-SHUFFLE-V3`、`MP12-GAUSSIAN-REFRESH-V3`。

每个槽位同时承诺公共偏移和本成员的线性像。同行在建钥时核对已验证的 `Y_R`，补池时打开原锚点的固定字段，并检查新像能按指定次数插值回公共偏移。争议证明将同一扰动向量与成员线性像绑定，挑战域为 `QTN-VETKD-EXTRACT-FS1-V4|`。旧成员重分享的多项式承诺由 `QTN-VETKD-RESHARE-DEALER-V1|` 和 `QTN-VETKD-RESHARE-AAD-V4|` 认证，接收者在合并前逐一验证。

联合托管流程还核对每个接收者的原始分包、重分享前后的常数项、Schur 因子及私有掩码与偏移量的分享次数。补池结束时，各方在本地重新验证终局用量。只有验证过的游标才允许裁掉已用槽位，保留槽位按帧重开并同时验证新旧树中的位置。

**离线锚点校验。** 独立参与方建钥或补池发布锚点之前，每个成员先固定带掩码的陷门像、纪元掩码承诺及每个新槽位的扰动承诺。新槽位按每批最多 22 个分批校验。每批以 `t−1` 次多项式分享 35 个全新的掩码多项式，各成员先承诺自己的掩码求值，再生成共同挑战。名册与批量证明上下文分别使用 `QTN-MP12-ANCHOR-ROSTER-V2|` 和 `QTN-MP12-ANCHOR-BATCH-PROOF-V1|`。

离线关系（AIR ID 11，`VetKdAnchorBatchAir`）用一份 STARK 证明整批槽位。给定 `F_{Q^5}` 中的随机 `τ` 和五个随机向量 `z^(k)`，证明校验覆盖每个槽位全部扰动多项式的 `T0 = M0 + Σ τ^i p_i`，并对 `k = 0..4` 校验 `T1,k + Z_R z^(k) = M1,k + (S_pad A_pad + E_pad) z^(k)`。各成员逐一检查全部 35 个带掩码响应能否由次数低于 `t` 的多项式给出，配合已有的公开 `Y_R` 校验。即使生成过程中裁掉旧槽位，投票前也要比对已验证承诺与最终树。掩码和私有开口均不公开。进程内的联合托管建钥与重分享助手持有全部开口，直接检查原始份额。联合重分享还固定旧届终局锚点，校验新旧常数项相等。

独立参与方路径中，每个成员为每组最多 22 个新槽位生成一份证明（每次建钥或补池至少一份），并验证全员证明。这些仪式证明使用 30 次查询配置：FRI 查询可靠性在猜想的邻近间隙口径下为 `134.51` bit，在无条件 Johnson 界下仅为 `76.0` bit，低于 58 次查询的争议证明。响应分帧传输，会增加离线计算与通信开销。正常的在线授权提取仍然只在争议时需要证明。尚未完成外部审计或广域网容量实测。这些校验无法证明高斯输入确实独立采样、整个 MPC 执行正确，或旧仪式导入的材料满足新约束。测试时请使用同版工作进程并重新执行仪式。

---

用户发出一次提取请求，委员会内部要做多轮交互。配置 `mpc_peers` 后，签名者按已终局的名单建立认证 Mesh。驱动器只发启动命令、收取加密贡献并逐份发送给见证者。每个节点能看到同一份信封承诺表，只收到自己的私有密文。轮次按双字节大端数绑定到签名摘要、AEAD 和 PRG，耗尽时中止。验证者授权在审批、开始采样和派生时检查。同一决定的见证可复用仍新鲜且与密钥库检查点一致的派生授权，否则重新获取。9 人顺利完成这三个阶段需要 27 次授权检查，每次可能向多台验证者发出请求。

门限至少为 3 时，无论奇偶，签名者都可在空闲时预先共同生成与身份无关的秘密随机位、2 位一热指示表和乘法掩码。连接验证者时，驱动器每次在全部健康成员上准备 8 个槽位，该名册内任意满足门限人数的子集都可取用其中一个槽位，热槽位总数不超过 32 个。预计算用独立的临时链路密钥，每批只校验一次乘法记录，每个槽位只在内存中保留且只用一次。只有所有人确认相同摘要才会使用，每个槽位在 `QTN-SAMPLEG-BATCH-SLOT-V1|` 下有各自的摘要。如果订单在下次轮询前到达，驱动器会向原组查询一次，直接取用已经完成的结果。名册外的成员或工作进程重启会使预计算失效。工作进程在复用 Mesh 端口前会关闭未完成的会话。

在线阶段按公开的掩码值取数并行计算借位，在打开差值前执行七通道、1,024 路折叠的主动校验和综合症检查。每层先提交挑战种子再揭示。预计算命中时，测试中的在线交换不超过 20 次，另有一次 Mesh 最终摘要确认。冷启动、换组或准备未完成时，采样器在线生成所需随机数。评估持续吞吐须计入准备成本、链头查询、磁盘、传输和终局时间。

同一公钥的 `rho_a`、`b_packed` 和 `mpk_digest` 保持不变。提取的 `threshold` 和 `num_parties` 随已证明的 epoch 更新，校验旧回执需保留对应 epoch 的参数。离线使用本地 `--mpk` 时，非默认链须显式提供 `--chain-id`。空 UTC 子身份归一为 `public`，其他后缀为 1 到 128 字节，字符集为 `[A-Za-z0-9._:/@+-]`。可用 `try_vetkd_ibe_encrypt_scoped` 和 `client_recover_scoped_identity_key_for_chain` 指定链。[补池操作](threshold-protocol-21.zh-CN.md#pool-replenish)使用独立的加密槽位记录，需等待新承诺终局。

## 5. 核心参数与性能速查表

| 指标 / 参数 | `qtn` 当前实现规格 | 说明 |
| :--- | :--- | :--- |
| **底层格密码构造** | Module-MP12 Gadget 陷门 + Dual-Regev FO-IBE | 多项式环 $R_Q = \mathbb{Z}_Q[X]/(X^{256}+1)$，$Q = 2^{30}-2^{18}+1 < p_{\text{KB}}$ |
| **矩阵维度与范数界** | $(k, m_0, m_1) = (6, 12, 30)$, $b=64, \ell=5$ | $\mathbf{sk}_{\mathsf{id}} = 42$ 个多项式（20-bit 紧凑打包纯格载荷 `26,880 B`）· $\sigma_G = 150, \sigma_{\text{pre}} = 64{,}000, \beta_{\text{sk}} = 480{,}000$（不经意 `SampleG`, `sample_g_draws = 1`） |
| **格密码安全强度（Core-SVP）** | MPK 与 FO-IBE `148.0b / 134.4b` · 稠密 `tpk` `188.3b / 170.9b` | 主公钥 `MPK`、离线 FO-IBE 密文与稠密三元 `RLWE-2048` 传输盲化强度 |
| **离线加密 / 解密** | **51.64 / 59.36 µs** | 64 字节明文，复用已验证公钥，M1 Pro、仓库 test 配置。每批 256 次，共 15 批，报告批均耗时的中位数。[历史测量数据](research/pq-vetkd/README.md#published-measurements) |
| **争议提取证明（`VetKdExtractShareAir`）** | `112 列 × 4,096 行`（`KoalaBear` 5 次扩域，`58` 次 FRI 查询） | 乐观正常路径 `0` STARK；争议裁决按需触发（**Proven Johnson 界 `131.70 bits`** / 猜想口径 `134.12 bits`） |
| **提取费用与上限** | 链上按单实施有界授权配额控制 | 每把主钥终身最多 1,048,576 次授权，本地解密不计入 |

### 9-of-13 单笔提取基准

在四个独立进程中各运行两笔本地 9/13 订单，平衡模拟 RTT 的先后顺序。2 ms 和 10 ms 下，已准备订单至客户端恢复的中位数为 **213.1 ms** 和 **469.9 ms**，均为 25 轮。逐单计入准备时间后的中位数为 5.205 s 和 5.692 s。计时排除真实网络、持久化和终局。[分段计时归档](research/pq-vetkd/README.md#published-measurements)

最终 CLI 提交 `34b18993a7bd` 的独立复跑中，64 B 热加密和热解密为 51.94 / 59.69 µs，模拟 RTT 为 2 / 10 ms 时已准备订单至客户端的中位数为 372.6 / 648.7 ms。[复跑数据归档](research/pq-vetkd/README.md#published-measurements)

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

## 6. 一分钟命令行动手实操

启动本地 `rta-core` 开发节点后，你可以直接复制以下命令，亲手走完“拉取 `MPK` $\rightarrow$ 断网离线加密 $\rightarrow$ 盲化提取密钥 $\rightarrow$ 本地自检并离线解密”的完整闭环：

```bash
# 1. 在终端 1 启动本地单机开发节点（默认监听 127.0.0.1:18880）
cargo run --release -p rta-core -- --serve --dev-single-host-direct-sign --dev --data-dir /tmp/qtn-dev

# 2. 在终端 2 创建并注册后量子 ML-DSA-65 本地测试账户
cargo run --release -p rta-cli -- keygen --alg mldsa65 --out /tmp/alice.json
cargo run --release -p rta-cli -- faucet --key /tmp/alice.json --liquid 50 --bond 20 --pq-lock --gas 200

# 3. 一次性保存全网主公钥 MPK，随后即可 100% 本地离线加密！
ALICE_ID=$(python3 -c 'import json; print(json.load(open("/tmp/alice.json"))["account_id"])')
curl -s http://127.0.0.1:18880/pki/vetkd/mpk -o /tmp/mpk.json

cargo run --release -p rta-cli -- vetkd encrypt \
  --mpk /tmp/mpk.json \
  --scope-account "$ALICE_ID" \
  --suffix "vault/notes" \
  --message "来自后量子离线身份加密的机密消息！" \
  --out /tmp/cipher.json

# 4. 生成一次性 RLWE-2048 传输密钥对，盲化提取一次身份私钥并完成本地代数自检（默认纯 JSON；纯 CBOR 可加 `--format cbor` 并使用 `.cbor` 后缀）
cargo run --release -p rta-cli -- vetkd keygen-tpk --out-tpk /tmp/tpk.json --out-tsk /tmp/tsk.json
cargo run --release -p rta-cli -- vetkd extract-key \
  --key /tmp/alice.json \
  --mpk /tmp/mpk.json \
  --scope-account "$ALICE_ID" \
  --suffix "vault/notes" \
  --tpk /tmp/tpk.json \
  --tsk /tmp/tsk.json \
  --out /tmp/sk_id.json

# 5. 用已验证的身份密钥在本地解密。
cargo run --release -p rta-cli -- vetkd decrypt \
  --mpk /tmp/mpk.json \
  --sk-id /tmp/sk_id.json \
  --ct /tmp/cipher.json

# 6. 后量子公共 UTC 时间锁（纯 CBOR `--format cbor` + `0x51` 类型化 `--envelope` 示例）
curl -s -H "Accept: application/cbor" http://127.0.0.1:18880/pki/vetkd/mpk -o /tmp/mpk.cbor
cargo run --release -p rta-cli -- keygen --format cbor --alg mldsa65 --out /tmp/alice.cbor
cargo run --release -p rta-cli -- faucet --format cbor --key /tmp/alice.cbor --liquid 50 --bond 20 --pq-lock --gas 200
UNLOCK_UTC=$(($(date +%s) + 2))
cargo run --release -p rta-cli -- vetkd timelock-encrypt --format cbor \
  --mpk /tmp/mpk.cbor \
  --chain-id qtn-sovereign-devnet-5 \
  --unlock-utc "$UNLOCK_UTC" \
  --message "定时解禁的后量子安全公告！" \
  --envelope --out /tmp/timelock_ct.cbor
sleep 3
cargo run --release -p rta-cli -- vetkd extract-key --format cbor \
  --key /tmp/alice.cbor \
  --mpk /tmp/mpk.cbor \
  --scope-timelock-utc "$UNLOCK_UTC" \
  --public-tpk \
  --out /tmp/timelock_sk.cbor
cargo run --release -p rta-cli -- vetkd timelock-decrypt --format cbor \
  --mpk /tmp/mpk.cbor \
  --chain-id qtn-sovereign-devnet-5 --ct /tmp/timelock_ct.cbor
```

### 核心代码模块地图

| 代码路径 | 职责说明 |
| :--- | :--- |
| [`crates/rta-core/src/pq_vetkd.rs`](../crates/rta-core/src/pq_vetkd.rs) | Module-MP12 格陷门、`CachedA0` 共享 `rho_A`、SIMD（`NEON`/`AVX2`）NTT/`CBD_4`/`6×7` 蒙哥马利点积、`VetKdIdentityScope`、Dual-Regev FO-IBE 离线加解密、`RLWE-2048` 传输层盲化与客户端代数自检 |
| [`crates/rta-core/src/pq_vetkd/`](../crates/rta-core/src/pq_vetkd/) | 规范 `0x51` 信封编解码（`envelope.rs`）、多主密钥生命周期与 30 年分层 `UtcLong` 预算（`lifecycle.rs`）及钉扎客户端密钥目录（`directory.rs`） |
| [`crates/rta-core/src/beacon_pke.rs`](../crates/rta-core/src/beacon_pke.rs) | 批量一次性门限 RLWE-PKE（`Q_MLDSA, k=6, CBD_4`、`4.7 KiB` 密文、`208.2b/188.9b` Core-SVP、0% 解密失败率），将 `StrongBeacon` 与 MP12 陷门额度彻底解耦 |
| [`crates/rta-core/src/mp12_mpc.rs`](../crates/rta-core/src/mp12_mpc.rs) | 主动安全不经意 `SampleG`（`sample_g_draws = 1`）与 MAC 保护的密态综合征投影 |
| [`crates/rta-mpc/src/vetkd_trapdoor_dkg.rs`](../crates/rta-mpc/src/vetkd_trapdoor_dkg.rs) | 基于 Schur 补的分布式格陷门生成、扰动池续池与 `MPK` 不变的动态 `t-of-n` 委员会重分享 |
| [`crates/rta-core/src/vetkd_protocol.rs`](../crates/rta-core/src/vetkd_protocol.rs) | 门限提取会话状态机、`VetKdSelfTestAttestation` 激活自检与密态份额聚合 |
| [`crates/rta-zk/src/vetkd_share.rs`](../crates/rta-zk/src/vetkd_share.rs) | `112 × 4,096` Plonky3 `KoalaBear` `VetKdExtractShareAir`（`58` 查询 Proven Johnson-Bound 争议证明电路） |

补池或换届终局后，即使无引用槽位分块暂时删不掉，签名者也能启用新状态。检查点同时清理在该高度到期的旧 K0 记录。私有争议输入另有持久化删除队列。新届次提交后若删除失败，worker 会报告清理待完成，重试成功后再确认就绪。[签名者存储与恢复](storage-architecture-rfc.zh-CN.md)

在 Apple M1 Pro 上以 test 配置复测提交 9e2e1b1，回放 4,096 帧 WAL 的重开耗时为 16.37 ms，含一份争议证明归档的三主钥换届耗时为 4.066 s。两项各测一次。另起七个独立进程复测 WAL 重开，中位数为 1.81 ms，范围为 1.59 至 11.43 ms。 [工作进程复测记录](research/pq-vetkd/README.md#worker-maintenance-repeat)

---

## 7. 当前原型边界与主网上线安全门禁

Rootance 如实披露主网上线前置条件（项目当前处于测试网前活跃开发阶段，线上协议、存储 Schema 与签名密钥库等内部版本号将在公开测试网启动时统一重置为 `1`）：

1. **单机联调模拟器与多机密钥库隔离边界**：`rta-core --serve --dev-single-host-direct-sign --dev` 会从本地 `genesis_seed` 确定性派生测试密钥，仅供本地快速开发仿真；非仿真环境必须使用具备 `Argon2id` 加密密钥库（`--passphrase-file`）的独立多机 `rta-signer` 节点及无发牌方分布式陷门 DKG（`rta_mpc::vetkd_trapdoor_dkg`）。
2. **STARK 双口径可靠性说明**：换届重分享证明（`ReshareDealAir` / `ReshareAccAir`，`>= 129.1 bits`）与争议按需触发的 `VetKdExtractShareAir`（**`131.70 bits` 无条件 Proven Johnson-Bound** / `134.12 bits` 猜想口径）均统一升级为 `58` 次 FRI 查询（`log_blowup = 4`, `16-bit` PoW）。
3. **外部独立密码学审计与内存压测**：主动敌手模型下不经意 `SampleG` 多查询分布分析、全合法原像集合的解密失败率（`DFR`）形式化论证、`VetKdExtractShareAir` 约束完备性审计以及大批量离线 DKG/扰动池内存峰值实测，均须在主网上线前独立完成。`scripts/verify_lattice_security.py` 中 27 位密文与 28/23 位传输分片的噪声裕量基于独立、中心化舍入误差模型，实际确定性模数切换误差的上界仍待证明。
