# Rootance 协议与密码学规范

**[English](blueprint.md) | [简体中文](blueprint.zh-CN.md)** · [白皮书](whitepaper.zh-CN.md) · [门限 ML-DSA-65](threshold-mldsa65.zh-CN.md) · [PQ-vetKD](pq-vetkd.zh-CN.md) · [MTC 证书](merkle-tree-certificates.zh-CN.md) · [治理与权责规范](governance-and-roles.zh-CN.md) · [用户与开发者指南](user-guide.zh-CN.md) · [AccountId 规范](account-id-design.zh-CN.md) · [API 参考](api-reference.md)

> **成熟度声明**：`rootance` 当前处于活跃开发阶段的**多主机测试网就绪原型**（包含 `rta-node` Commonware BFT + 统一主动安全 `GF(2^4) \subset GF(2^128)` `rta-mpc` + `rta-zk` Plonky3 `KoalaBear` STARK 多进程栈，以及单机 `rta-core --serve --dev-single-host-direct-sign --dev` 联调模拟器；线协议、存储 Schema 与签名密钥库等内部版本号将在公开测试网启动时统一重置为 `1`），并非已完成外部审计的生产主网软件。本文明确区分 *（1）当前已实现的多进程测试网能力*、*（2）单机联调模拟器边界* 与 *（3）外部第三方密码学审计、FIPS 140-3 Level 3 HSM 及 CCADB 主网上线前置条件*。

- **官方域名与 DNS `CAA` 标识**：`rootance.org`（`0 issue "rootance.org"`）
- **官方代码仓库**：`https://github.com/Rootance/rootance`
- **根证书与签发机构标识**：`O=Rootance Authority, CN=Rootance Root G1` / `CN=Rootance Issuing CA G1`
- **核心标准**：NIST **FIPS 204**（`ML-DSA-65`）、IETF **RFC 9881**（X.509 ML-DSA）、IETF **RFC 9964**（JOSE/COSE ML-DSA，`COSE -49`、`kty: AKP`）、IETF **RFC 9052 / 9053**（`COSE_Sign1` / `COSE_Key`）、IETF **RFC 8949**（CBOR）、IETF **RFC 8555**（ACME v2）、IETF **RFC 9773**（ARI）

---

## 1. 定位与双根并行架构

Rootance 定位为一条**去中心化、经济自持续的后量子 PKI 主权公链（Sovereign App-Chain）**，而非中心化 CA 或依赖捐赠的工具软件。鉴于公共浏览器根证书库（CCADB / Chrome / Mozilla）的准入审核通常耗时 2–5 年且对法人与硬件有刚性要求，协议在同一条 PoS-BFT 公链上拆分出**双轨并行根架构**：

| 维度 | Track A：公共 WebPKI 合规根（CQRP / CCADB） | Track B：原生主权根（优先上线创收） |
| :--- | :--- | :--- |
| **目标依赖方** | 公共浏览器（Chrome 抗量子根库 CQRS、Mozilla、Safari） | AI Agent 网络（`PQ-ICCSA`）、多云零信任 mTLS、加密通信（`dMsg`）、IoT、Web3 RPC 与跨链桥 |
| **落地节奏** | 需完成年度 WebTrust / ETSI 与 CCADB 公审 | **立即可用**：通过轻客户端 SDK / Sidecar 离线验证 `43-of-64` BFT 终局与 MTC 证明 |
| **私钥托管方式** | 非营利基金会 `Rootance Authority` + **现成 FIPS 140-3 Level 3 HSM 执行 `t-of-n` 独立标准 `ML-DSA-65` 共同签名（共签）**（不受限于定制门限 HSM 固件认证） | 去中心化 `9-of-13` / `11-of-16` 门限 `ML-DSA-65` + 可归因 ZK/MPC 故障证明与 28 天委员会退出冷却 |
| **证书格式** | IETF PLANTS **追加型稠密默克尔树证书**（7 天短期证书 + ACME ARI + 独立第三方镜像共签）+ RFC 9881 X.509 回退 | 紧凑默克尔包含证明 + 纯 `serverAuth` / 纯 `emailProtection` 隔离的 RFC 9881 X.509v3 |

### 1.1 WebPKI 合规对齐（Chrome 2027 CQRP 与 CA/B BR）

针对 Chrome 仅接受默克尔树证书的 [Chrome 抗量子根计划政策（`CQRP`）](https://googlechrome.github.io/chromerootprogram/cqrp/policy/)（`2026-12-04`）、Chrome 根计划政策于 **`2027-03-15`** 生效的自动化与纯 `serverAuth` 要求，以及 CA/Browser Forum 证书最长有效期缩减路线（`200 天 → 2027 年 3 月 100 天 → 2029 年 3 月 47 天`），`rta-core` 强制执行：
- **严格 EKU 隔离**：将 `CertProfile::EndEntityTlsServer`（纯 `id-kp-serverAuth`）与 `CertProfile::EndEntitySmime`（纯 `id-kp-emailProtection`）彻底分离，禁止混装叶证书 EKU。
- **不可伪造的 `<= 100 天` 有效期红线**：X.509 叶证书默认 **90 天**（`3,888,000` 个 2 秒块；CQRP 短期配置为 7 天），IETF PLANTS MTC 配置覆盖短期 `mtc` / `mtcShortlived` / `mtc-track-a`（7 天）、`mtcServer`（45 天，`<= 47d`）以及主权 Track B `mtcClient` / `mtc-track-b`（90 天），全部承诺于 `MTCLogEntry` 内并由带时钟锚定的 12 步 PLANTS 验证器（`verify_mtc_certificate`）严格核验。
- **CA/B BR §7.1 序列号熵值**：16 字节正整数序列号，含 **126 bit** CSPRNG 输出（下限 64 bit）。网关签发的证书直接使用网关 CSPRNG；链上交易申请的证书由出块者 CSPRNG 种子派生序列号（`SHA3-256("QTN-TX-SERIAL-V7|" || block_entropy || tx_index)`），出块前不可预测，重放区块时可复现。
- **含首尾的有效期计算**：`notAfter = notBefore + 天数 × 86,400 − 1 秒`（RFC 5280 / BR §1.6.1 同时计入首尾两端），因此 7 天 profile 恰为 604,800 秒（符合 BR 短期证书定义），90 天叶证书也严格低于 100 天上限。
- 签发 CA 签署叶证书吊销列表（`/pki/crl.pem`），根 CA 签署 CA 证书吊销列表（`/pki/root-crl.pem`）。订户吊销原因码限定为 `{0, 1, 3, 4, 5, 9}`。原因码为 `0` 时省略 `reasonCode` 扩展。
- **CAA（RFC 8659）**：在挑战验证前通过配置的解析器检查（处理 CNAME/别名链、`issue` / `issuewild`、critical 标志），签发时要求检查结果不超过 8 小时（BR §3.2.2.8）。当前原型阶段为单一视点。
- **独立第三方镜像共签与 C2SP Profile（`draft-ietf-plants-merkle-tree-certs-09`）**：`MtcCheckpoint` 与 Standalone MTC 在 `"subtree/v1\n\0"` 域上强制要求 `CA Cosigner` + `>= 2` 独立外部 `0x06` `ML-DSA-44` Mirror Cosigner 协签（Track A 镜像法定人数不足时严格失败关闭，并绑定 C2SP 公钥哈希 `key_id` 与镜像自身独立见证时间戳），同步提供 `< 2 µs` 验签、$O(\log R)$ 二分吊销查询的 0 签名 Landmark-Relative MTC，以及基于 Rootance IANA PEN `56555` + C2SP 日志前缀 OID `1.3.6.1.4.1.64829.2.2`（`SEQUENCE OF IA5String`）的高度 8（`8,192 B` 不可变瓦片）`C2SP tlog-tiles` 与 `c2sp.org/signed-note` 检查点。
- **稠密 IETF PLANTS MTC 证明体积缩放（`id-alg-mtcProof = 1.3.6.1.5.5.7.6.67`）**：取代已退役的 256 层稀疏树 `CompressedSmtProof`，追加型高度 8 瓦片树按 `32 B × ⌈log₂(landmark_span)⌉` 对数缩放：

| 单地标窗口内证书规模（`W`） | 包含路径兄弟节点数 | 0 签名 Landmark-Relative `mtcProof` 体积 | Standalone MTC（`CA + 2 Mirrors`，`3 × 2,420 B` `ML-DSA-44`） |
| :---: | :---: | :---: | :---: |
| `256`（`1` 枚高度-8 瓦片） | `8` | **`~300 B`**（`0` 枚 `ML-DSA-65` 签名） | `~9.7 KB` X.509 总 DER（`mtcProof` `~7.5 KB`） |
| `65,536`（`256` 枚瓦片） | `16` | **`~556 B`**（`0` 枚 `ML-DSA-65` 签名） | `~9.9 KB` X.509 总 DER（`mtcProof` `~7.8 KB`） |
| `1,048,576`（百万窗口） | `20` | **`~684 B`**（`0` 枚 `ML-DSA-65` 签名） | `~10.1 KB` X.509 总 DER（`mtcProof` `~7.9 KB`） |
| `16,777,216`（`16.7M` 窗口） | `24` | **`~812 B`（严格 `< 1 KB`）** | `~10.2 KB` X.509 总 DER（`mtcProof` `~8.0 KB`） |

---

## 2. 共识问责、优先吊销与资源准入控制

### 2.1 有界单调 BFT 物理墙钟与槽位解耦

Rootance 将连续递增的 Simplex 区块高度 `height`（`1, 2, 3, ...`）与物理共识时间戳 `timestamp_unix_ms` 严格解耦：

- **严格单调与时钟偏斜边界**：每个终局区块强制满足 `timestamp_unix_ms > parent.timestamp_unix_ms`。在线 BFT 投票阶段拒绝超前本机墙钟超过 `MAX_FUTURE_CLOCK_SKEW_MS = 5_000`（5 秒）的提案；历史区块重放与冷启动追赶则仅校验父子单调约束，绝不读取本机 `SystemTime::now()`，确保 100% 确定性重放。
- **2 秒物理墙钟槽**：协议时间窗口、委员会退出冷却期限（L1 验证者 `14 天` / L2 门限签名节点 `28 天`，绑定 `unbond_unlock_unix_ms`）以及 `StrongBeacon` 强随机信标收集窗口（`W = 30` 个墙钟槽）均严格按 2 秒物理墙钟槽推进。同一 2 秒窗口内的突发快块绝不会缩短安全冷却期或信标收集窗口。

### 2.2 独立优先吊销通道与限流豁免

- **永不阻塞的紧急吊销**：私钥泄露后的证书与身份吊销（`RevokeCert`、`POST /acme/revoke-cert`、`POST /pki/iccsa/revoke`）属于协议级公共安全红线。网关吊销请求通过独立优先通道写入 `SystemOp::RevokeCertRecord`，豁免常规区块限流与 `MAX_PENDING_SYSTEM_OPS` 队列积压上限。
- 通过 ACME 吊销传统 X.509 叶证书时，签发 CA 会重签其 CRL。吊销 MTC 时，网关更新对应轨道的签名吊销状态。读取任一 CRL 时，网关会检查两份列表并刷新已满 3.5 天的列表。每次重签都会递增 `cRLNumber`，有效期为 7 天。

### 2.3 标准 ACME EAB 与企业自动化集成

- ACME 客户端通过 `/acme/directory` 发现端点，用 `ES256` 或 `ML-DSA-65` 签署账户请求。即使账户采用 `ES256`，最终签发仍要求提交由订户的 `ML-DSA-65` 密钥签署的 PKCS#10 CSR。
- 运维方可在签名的 `/acme/new-account` 请求中附带 `HS256` 外部账户绑定（EAB）。链上 Passkey 交易使用独立的 `COSE_Sign1` 接口。

---

## 3. 密码学参数与安全强度估算

下表采用标准 core-SVP BKZ primal uSVP / SIS 口径（经典 `0.292b`，量子 `0.265b`）：

| 子系统 | 环与模数 | 维数 `N` | 密钥 / 噪声分布 | Dealer 数 | 经典 / 量子安全估算 | 实现状态与边界说明 |
| :--- | :--- | :---: | :--- | :---: | :--- | :--- |
| **门限 `ML-DSA-65`**（`dkg`/`stash`/`signer` + `crates/rta-mpc`） | `q = 8,380,417`（23-bit NTT） | `K=6, L=5`（`1280`） | 精确 `U[-4, 4]`（`σ = 2.58`） | `f + 1`（`5` 或 `6`） | **182.2b / 165.4b** MLWE（FIPS 204 L3） | `crates/rta-mpc` 同时包含逐线带 MAC 的 `active` 参考工作进程引擎（`signer_worker.rs`）与硬件加速 128 路位切片 `GF(2^128)` + 1-RTT 后量子 AEAD 16 槽引擎（单槽 `~19.6%` / 16 槽包 `~97%` 命中率、`ExcludeSilent` 自动隔离重试；主网审计前将收敛为单一诚实多数恶意安全位切片引擎）。 |
| **快速 BFT 平面**（`fast_plane.rs`，仅单机 Devnet） | `Q_C = 2^52 - 4095`（52-bit NTT） | `K=L=10`（`2560`） | 精确 `U[-4, 4]`，噪声淹没界 `2^40` | `f + 1 = 22` | **~146.6b / ~133.0b** MLWE · **~144.0b / ~130.6b** MSIS | 仅保留用于单机 Devnet 兼容；多机 `crates/rta-node` 已由 Commonware `simplex` + 面向 `~460 B` `SimplexHeader` 的独立可归因 FIPS 204 `ML-DSA-65` 投票 + 58-query Proven Johnson-Bound（`131.85b`）双层非对称 `43-of-64` Plonky3 `KoalaBear` `FinalityAggregateAir` 地标 STARK 取代。 |
| **Module-MP12 离线 `PQ-vetKD`**（`pq_vetkd.rs` + `mp12_mpc.rs` + `rta-zk`） | `Q = 2^30 - 2^18 + 1`（30-bit NTT） | `k=6, m_0=12, m_1=30`（`sk=42` 多项式） | 陷门与 IBE `U[-2, 2]`，主动安全不经意 `SampleG`（`sample_g_draws = 1`, `σ_G = 150`, `σ_pre = 64,000`, `β_sk = 480,000`），稠密三元 `tpk` `P(±1)=7/64` | 动态 `t-of-n`（`NodeId > 20`） | **148.0b / 134.4b** MPK 与 FO-IBE · **188.3b / 170.9b** 稠密 `RLWE-2048` `tpk` · **131.70b** Proven Johnson（`58` Q）/ **134.12b** 猜想争议 STARK | **真正离线 FO-IBE + 乐观提取（争议按需触发 `58` 查询 `112 × 4,096` `VetKdExtractShareAir`）。** 发送方本地离线加密约 `51.64 µs`（`ValidatedMpk`、0 STARK、0 RPC）；接收方一次乐观提取 `sk_id`（正常路径 0 STARK，本地执行 `[A_0 | B] sk_id ≡ u_id (mod Q)` 与范数界自检）后即可无限次离线解密（约 `59.36 µs`）；`MPK = (rho_A, B)` 跨届重分享逐比特不变。 |
| **Passkey 认证（`cose2`）** | `COSE -7`（`ES256` P-256）+ `COSE -49`（`ML-DSA-65`，**RFC 9964**）+ 可选启用 PQ-II `-65570` 混合 | — | OS CSPRNG | — | 真实 NIST P-256（经典）+ FIPS 204 L3（后量子） | `pq_lock` 开启后永久禁止 `COSE -7` 执行**一切**状态修改交易。CLI/SDK 交易默认采用未绑定 `COSE_Sign1`（上下文 `webauthn-cose-49-mldsa65-rfc9964`）；可选启用的 PQ-II（`Q4`）支持绑定 RP 的 WebAuthn 断言（`ES256` 与 `-65570` 混合凭证）。 |

离线加密与解密的耗时来自同一台 M1 Pro 上 64 字节消息的成对复测，使用已验证公钥及仓库 test 配置，报告 15 批均值的中位数。[实验方法和数据](research/pq-vetkd/README.md)

### 3.1 已实现的信任模型

依赖上文门限相关结论之前，请先阅读：

- **门限执行。** `rta-core --serve --dev-single-host-direct-sign --dev` 运行开发模拟器（必须显式附带 `--dev`）。Simplex 处理有类型的订单、尝试和回执。[Simplex 门限协议说明](threshold-protocol-21.zh-CN.md) 列明独立 MPC 参考模块与守护进程各自支持的功能。 每个调用者最多有一笔在途 vetKD 派生。选定成员通过认证 Mesh 交换掩码数据。槽号在每届内独立计数，主密钥使用序号跨届累计。取消的预登记不进入 CRL。已签发证书的撤销按快照高度纳入清单。持份者独立核验 `/rpc/threshold/proofs/{slot}/{call_id}` 的同根证明。未激活的密钥仅允许专门授权的自测。签名者在挑战时限内切换无法提供完整同根证明的数据源。
- **可复现安全估算与外部审计。** 全部 Core-SVP MLWE 估算、`PQ-vetKD` 噪声淹没余量与 Plonky3 STARK 安全性均已通过 `python3 -B scripts/verify_lattice_security.py` 可复现核验（支持 `--emit-sage` 导出上游 `malb/lattice-estimator` 脚本）。外部独立第三方密码学审计与 FIPS 140-3 Level 3 HSM / CCADB 合规仍是主网上线前置门槛。

---

## 4. 传输编码与认证格式：`cbor2` + `cose2`

- **P2P 副本 TCP RPC（`crates/rta-core/src/p2p_node.rs`）**：采用紧凑 **RFC 8949 二进制 CBOR** 帧（`cbor2::to_vec`），并封装为 **RFC 9052 / RFC 9964 `COSE_Sign1`**（`alg = -49` `ML-DSA-65`，`external_aad = "QTN-P2P-COSE-V3|" || rpc_nonce`），拒绝未鉴权与重放请求。
- **Passkey 凭证与交易（`crates/rta-core/src/chain_kernel.rs`）**：凭证支持标准 **`COSE_Key`** 规范 CBOR 导入导出（`-7` 为 `kty = 2 / EC2 / P-256`；`-49` 为 `kty = 7 / AKP`，RFC 9964）。每笔交易签名均为经校验的 **`COSE_Sign1`**，覆盖完整带长度前缀的交易摘要及 `external_aad = (chain_id, sender, nonce)`。
- **IETF PLANTS MTC 检查点与静态瓦片（`crates/rta-core/src/mtc_plants/` 与 `crates/rta-node/src/mtc_tiled_store.rs`）**：支持确定性 RFC 8949 规范 CBOR `MtcCheckpoint`、`C2SP mtc-tlog` `checkpoint`/`landmarks` 与 `8,192 B` 不可变高度-8 瓦片。

### 4.1 区块、轻客户端与确定性重放（`RFC-002`）

- **状态根**（`QTN-BLOCK-STATE-ROOT-V8|`）：链 ID、高度、出块时间、父哈希、统一状态根 `state_root`（覆盖 22 个 `QTN-STATE-V8|<NS>|` 命名空间的 `StateDb::root()`）、`block_mmb_root`（映射自 `L1HeaderTiledLog` 的 `parent_header_log_root`）、`ct_mmb_root`（双轨 IETF PLANTS 高度-8 瓦片透明日志）、交易 / 待执行系统调用 / 回执根、物理墙钟槽增量（`wall_slot_emission_slots`，`0..=1,800`）、系统操作根、出块随机熵 `block_entropy`（`FastBeacon`）与单块账务根（`QTN-BLOCK-ACCOUNTING-V8|`，同时承诺 `pos_seal.randao_reveal` 与 `next_randao_commit`）。轻客户端还会检查高度严格递增、时间戳单调、`emission_slots <= 1,800`（1 小时上限，同槽突发快块为 `0`），以及交易 / 系统操作根与区块体一致。
- **统一状态树与 `StateDb`（[RFC-002](storage-architecture-rfc.zh-CN.md)）**：退役旧版 `merkle.rs` `accounts_root`，收敛为 22 个域分离命名空间（`GLOBAL`、`ACCT`、`DELEG`、`RVOTE`、`CERT`、`IDENT`、`DACME`、`SIGNER`、`COMM`、`SLASH`、`REWARD`、`SYSCALL`、`RECEIPT`、`SYSOP`、`THIST`、`BBUF`、`BEACON`、`VK`、`APPC`、`APPR`、`STKCP`、`TPK`，键格式 `Sha256("QTN-STATE-V8|<NS>|" || canonical_id)`，运行于 `partitioned::p64k`），单根同时支持当前值包含证明（`KeyValueProof` / `Inclusion`）与不存在性证明（`ExclusionProof`）。
- **轻客户端**：`GET /chain/account/{id}/proof`（及多机验证节点 `GET /rpc/account/{id}/proof`、`GET /rpc/cert/{smt_key_hex}/proof`、`GET /rpc/randomness/*`）返回账户/证书/随机信标状态、包含或不存在证明、最新区块头字段及其终局证明（`Simplex` 支持按 `--known-landmark`、`--wots-root` 与 `--trusted-pk` 选择 `Landmark` / `Stark` / `Mldsa65` 三层证明）；`rta-cli verify account-proof --consensus-pk-digest <hex>`（以及 `rta-cli beacon verify` / `verify timestamp-token`）依次校验叶子 → `state_root` → `QTN-BLOCK-STATE-ROOT-V8|` → 签名。
- **不再有块外状态变更**：非直接用户签名的网关与 Simplex 门限动作——全部 **29 类强类型 `SystemOp` 变体**（水龙头/开户/赞助/Gas 铸造、证书与 MTC 日志追加/轮换/清理/吊销/归属、身份绑定与取代、凭证轮换、验证者罚没、`StrongBeacon` 及临时信标批次注册/种子/结算、多主钥 `PQ-vetKD` 生命周期/交接/补池/争议操作、后量子 TSA 时间戳锚定、UTC 时间锁归档、`Threshold` 与 `EnqueueGatewayOrder`）——先记入日志再封装入区块（`system_ops_root`）；网关手续费与其操作在同一区块中原子结算。
- 已认证 L1 验证者可通过出块提议系统操作或签名 `SubmitBeaconSeed` 回退交易补交随机信标种子。任意账户对同一摘要重复提交经认证的 TSA 请求均可幂等获取原始锚点。
- **重放**：区块携带完整交易、系统操作、网关手续费与出块熵；`Chain::replay_block` 以记录的高度、时间戳、熵与系统调用回执从父状态重新执行区块，并要求结果与记录完全一致。多机 `rta-validator` 将规范区块持久化至 `ColdCanonicalArchive`，将最近 24 小时见证与证书保存于 `PrunableAuthArchive`，并将永久锚点写入 `LandmarkAnchorStore`（`rta-core` 内存仅保留最近 128 个完整区块与 65,536 个摘要）。限制：重放方需要相同的创世配置（CA 身份、证明者公钥），系统操作仍由运营方授权而非用户签名。

---

## 5. 原型边界与主网演进路线图

| 模块 | 当前多机测试网与模拟器现状 | 主网上线前置条件 |
| :--- | :--- | :--- |
| **BFT 共识引擎** | 多机 `rta-validator` 基于 Commonware `simplex` + 可归因 FIPS 204 `ML-DSA-65` 投票（另有单机模拟器 `FastConsensusPlane`） | 跨地域广域网激励测试网压测 + 外部独立共识审计 |
| **DKG 与门限签名** | `crates/rta-mpc` Profile P2 无发牌方 DKG、硬件 `GF(2^128)` SPDZ MAC、无偏 20-bit FIPS 204 16 槽 Nonce（整包 `~97%` 命中率）与独立隔离副本密钥库（被拒槽 `z` 零泄露） | 全量分布式离线预处理压测与外部独立第三方密码学审计 |
| **传输层机密性** | `rta-node` 采用 `X25519 + FIPS 203 ML-KEM-768 + ML-DSA-65` 后量子混合传输，`rta-mpc` 采用 `1-RTT` 双向后量子 AEAD 流 | 外部协议安全复核与硬件密钥库集成 |
| **持久化与防重放墓碑** | 四支柱 `StorageEngine`（`p64k` QMDB + `ColdCanonicalArchive` / 24h `PrunableAuthArchive` / `LandmarkAnchorStore` + 高度-8 RFC 9162 `L1HeaderTiledLog` + `MtcTiledLogStore`）与 `128 B` `fixed::Journal` WAL（公开测试网启动时存储与密钥库版本号统一重置为 `1`） | 硬件 HSM 单调计数器与物理断电故障全量验收 |
| **MTC 树结构** | `draft-ietf-plants-merkle-tree-certs-09` 高度-8（`8,192 B` 瓦片）`C2SP mtc-tlog` 双轨追加型日志（`Track A log 1..=32768`、`Track B log 32769..=65535`）+ Standalone 与 0 签名 Landmark-Relative X.509 MTC | 浏览器互通联调与 CCADB / Chrome CQRP 根库合规审计 |
| **dACME 域名核验** | 默认公网 DNS `HTTP-01`（私网 SSRF 屏蔽；回环模式仅限 `--dev`）+ 加固的 `dns-01`（泛域名、TC→TCP、CNAME）+ 经单一解析器的 RFC 8659 `CAA`；副本守护进程兼任证明者，每个名称各自达到独立法定数（13 个中的 9 个），与 ICA 签名者分离 | 由分布在独立 ASN 的 L1 验证者出具证明：多视点 DNS / HTTP / CAA 交叉核验与 `TLS-ALPN-01` |
| **区块重放与归档** | 基于保留完整区块（`rta-core` 最近 128 个；`rta-node` 持久化 `zstd` `ColdCanonicalArchive` + 24h `PrunableAuthArchive` + 永久 `LandmarkAnchorStore`）的 `replay_block` | 多运营商归档镜像与外部审计工具链 |
| **网关系统操作** | 由运营方授权、写入区块的 `SystemOp`（水龙头 / 欢迎赠送仅限 devnet 且默认关闭） | 所有状态变更均为用户或验证者签名的交易；不再保留运营方特权铸造操作 |
| **L2 签名者层级** | 链上 `RegisterL2Signer` 与 Plonky3 `KoalaBear` ZK-VSR 重分享（`rta-node` / `rta-zk`） | 认证 HSM 硬件证明与主网准入治理 |
| **WebAuthn Passkey** | CLI/SDK 默认使用未绑定 `COSE_Sign1`；可选启用的 PQ-II（`Q4`）支持绑定 RP 的 WebAuthn 断言（`ES256` 与 `-65570` 混合凭证） | 主网级浏览器通行密钥交互体验与外部审计 |
| **可复用密钥离线 IBE** | Module-MP12 真正离线 FO-IBE（`ValidatedMpk` 约 `51.64 µs` 加密 / `59.36 µs` 解密）+ 私有分布式 `SampleG` + 稠密三元 `RLWE-2048` `tpk` + 乐观 0-STARK 提取（争议按需触发 `112 × 4,096` `VetKdExtractShareAir`）+ Schur 补陷门 DKG/重分享及离线锚点 STARK | 外部独立第三方密码学审计签字与可编程访问策略 |
| **HSM 托管与审计** | 纯软件原型（`fips_140_3_l3_hsm_attested = false`） | PKCS#11 / FIPS 140-3 Level 3 HSM 集成 + 独立第三方密码学与 WebTrust / ETSI 审计 |

### 5.1 工作进程与注册主钥说明

- 本地 worker 输入使用规范 CBOR。`IssuerJob` 的 5 个整数键和 `CancelVetKd` 的订单、决策字段见[接口定义](api-reference.md#63-local-holder-interface)。签名转录的可选键 8 记录换届门限，QSSU 交付头的 20 位元数据分配给版本低 4 位和接收方 16 位。
- 注册主钥按纪元记录槽位上限并固定旧委员会身份。L1 核验两届背书及逐钥公开自测后才开放新池。新委员会签名覆盖挑战和自测输出。补池按新旧两个锚点验证每个保留槽位的开口。详见[运营协议](threshold-protocol-21.zh-CN.md)。
