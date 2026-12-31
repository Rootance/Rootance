# Rootance 协议、密码学与经济模型规范

**[English](blueprint.md) | [简体中文](blueprint.zh-CN.md)** · [白皮书](whitepaper.zh-CN.md) · [门限 ML-DSA](threshold-mldsa65.zh-CN.md) · [PQ-TKD](pq-tkd.zh-CN.md) · [MTC 证书](merkle-tree-certificates.zh-CN.md) · [治理与权责规范](governance-and-roles.zh-CN.md) · [用户与开发者指南](user-guide.zh-CN.md) · [AccountId 规范](account-id-design.zh-CN.md) · [API 参考](api-reference.md)

> **成熟度声明**：`rootance` 当前处于活跃开发阶段的**多主机测试网就绪原型**（包含 `rta-node` Commonware BFT + 统一主动安全 `GF(2^4) \subset GF(2^128)` `rta-mpc` + `rta-zk` Plonky3 `KoalaBear` STARK 多进程栈，以及单机 `rta-core --serve --dev-single-host-direct-sign --dev` 联调模拟器；线协议、存储 Schema 与签名密钥库等内部版本号将在公开测试网启动时统一重置为 `1`），并非已完成外部审计的生产主网软件。本文明确区分 *（1）当前已实现的多进程测试网能力*、*（2）单机联调模拟器边界* 与 *（3）外部第三方密码学审计、FIPS 140-3 Level 3 HSM 及 CCADB 主网上线前置条件*。

- **官方域名与 DNS `CAA` 标识**：`rootance.org`（`0 issue "rootance.org"`）
- **官方代码仓库**：`https://github.com/Rootance/rootance`
- **根证书与签发机构标识**：`O=Rootance Authority, CN=Rootance Root G1` / `CN=Rootance Issuing CA G1`
- **核心标准**：NIST **FIPS 204**（`ML-DSA`）、NIST **FIPS 203**（`ML-KEM`）、IETF **RFC 9881**（X.509 ML-DSA）、IETF **RFC 9964**（JOSE/COSE ML-DSA，`COSE -49`、`kty: AKP`）、IETF **RFC 9052 / 9053**（`COSE_Sign1` / `COSE_Key`）、IETF **RFC 8949**（CBOR）、IETF **RFC 8555**（ACME v2）、IETF **RFC 9773**（ARI）
- **原生资产与服务燃料**：主权质押与结算代币 **`RTA`**（`1 RTA = 1,000,000 uRTA`）+ **纯销毁铸造单跳 `Gas`**（`minted_gas` + `received_gas`，`100%` 永久销毁 `RTA` 单向铸造、不可反向赎回、所有账户权利平等、紧急吊销 `0 Gas` 签发预付）

---

## 1. 定位与双根并行架构

Rootance 定位为一条**去中心化、经济自持续的后量子 PKI 主权公链（Sovereign App-Chain）**，而非中心化 CA 或依赖捐赠的工具软件。鉴于公共浏览器根证书库（CCADB / Chrome / Mozilla）的准入审核通常耗时 2–5 年且对法人与硬件有刚性要求，协议在同一条 PoS-BFT 公链上拆分出**双轨并行根架构**：

| 维度 | Track A：公共 WebPKI 合规根（CQRP / CCADB） | Track B：原生主权根（优先上线创收） |
| :--- | :--- | :--- |
| **目标依赖方** | 公共浏览器（Chrome 抗量子根库 CQRS、Mozilla、Safari） | AI Agent 网络（`PQ-ICCSA`）、多云零信任 mTLS、加密通信（`dMsg`）、IoT、Web3 RPC 与跨链桥 |
| **落地节奏** | 需完成年度 WebTrust / ETSI 与 CCADB 公审 | **立即可用**：通过轻客户端 SDK / Sidecar 离线验证 `43-of-64` BFT 终局与 MTC 证明 |
| **私钥托管与问责** | Phase 3 零链上特权合规接口载体（`O=Rootance Authority`）+ **现成认证 FIPS 140-3 Level 3 HSM 执行 `t-of-n` 独立标准 `ML-DSA` 共签**（不受限于定制门限 HSM 固件认证） | 去中心化 `9-of-13` / `11-of-16` 门限 `ML-DSA`（`ML-DSA-65`）+ 分源 `RTA` 质押罚没担保（28 天物理墙钟退出冷却）与可归因 ZK/MPC 故障证明 |
| **证书格式** | IETF PLANTS **追加型稠密默克尔树证书**（7 天短期证书 + ACME ARI + 独立第三方镜像共签）+ RFC 9881 X.509 回退 | 紧凑默克尔包含证明 + 纯 `serverAuth` / 纯 `emailProtection` 隔离的 RFC 9881 X.509v3 |

### 1.1 WebPKI 合规对齐（Chrome 2027 CQRP 与 CA/B BR）

针对 Chrome 仅接受默克尔树证书的 [Chrome 抗量子根计划政策（`CQRP`）](https://googlechrome.github.io/chromerootprogram/cqrp/policy/)（`2026-12-04`）、Chrome 根计划政策于 **`2027-03-15`** 生效的自动化与纯 `serverAuth` 要求，以及 CA/Browser Forum 证书最长有效期缩减路线（`200 天 → 2027 年 3 月 100 天 → 2029 年 3 月 47 天`），`rta-core` 强制执行：
- **严格 EKU 隔离**：将 `CertProfile::EndEntityTlsServer`（纯 `id-kp-serverAuth`）与 `CertProfile::EndEntitySmime`（纯 `id-kp-emailProtection`）彻底分离，禁止混装叶证书 EKU。
- **不可伪造的 `<= 100 天` 有效期红线**：X.509 叶证书默认 **90 天**（`3,888,000` 个 2 秒块；CQRP 短期配置为 7 天），IETF PLANTS MTC 配置覆盖短期 `mtc` / `mtcShortlived` / `mtc-track-a`（7 天）、`mtcServer`（45 天，`<= 47d`）以及主权 Track B `mtcClient` / `mtc-track-b`（90 天），全部承诺于 `MTCLogEntry` 内并由带时钟锚定的 12 步 PLANTS 验证器（`verify_mtc_certificate`）严格核验。
- **CA/B BR §7.1 序列号熵值**：16 字节正整数序列号，含 **126 bit** CSPRNG 输出（下限 64 bit）。网关签发的证书直接使用网关 CSPRNG；链上交易申请的证书由出块者 CSPRNG 种子派生序列号（`SHA3-256("RTA-TX-SERIAL-V7|" || block_entropy || tx_index)`），出块前不可预测，重放区块时可复现。
- **含首尾的有效期计算**：`notAfter = notBefore + 天数 × 86,400 − 1 秒`（RFC 5280 / BR §1.6.1 同时计入首尾两端），因此 7 天 profile 恰为 604,800 秒（符合 BR 短期证书定义），90 天叶证书也严格低于 100 天上限。
- 签发 CA 签署叶证书吊销列表（`/pki/crl.pem`），根 CA 签署 CA 证书吊销列表（`/pki/root-crl.pem`）。订户吊销原因码限定为 `{0, 1, 3, 4, 5, 9}`。原因码为 `0` 时省略 `reasonCode` 扩展。
- **CAA（RFC 8659）**：在挑战验证前通过配置的解析器检查（处理 CNAME/别名链、`issue` / `issuewild`、critical 标志），签发时要求检查结果不超过 8 小时（BR §3.2.2.8）。当前原型阶段为单一视点。
- **独立第三方镜像共签与 C2SP Profile（`draft-ietf-plants-merkle-tree-certs-09`）**：`MtcCheckpoint` 与 Standalone MTC 在 `"subtree/v1\n\0"` 域上强制要求 `CA Cosigner` + `>= 2` 独立外部 `0x06` `ML-DSA-44` Mirror Cosigner 协签（Track A 镜像法定人数不足时严格失败关闭，并绑定 C2SP 公钥哈希 `key_id` 与镜像自身独立见证时间戳），同步提供 `< 2 µs` 验签、$O(\log R)$ 二分吊销查询的 0 签名 Landmark-Relative MTC，以及基于 Rootance IANA PEN `56555` + C2SP 日志前缀 OID `1.3.6.1.4.1.64829.2.2`（`SEQUENCE OF IA5String`）的高度 8（`8,192 B` 不可变瓦片）`C2SP tlog-tiles` 与 `c2sp.org/signed-note` 检查点。
- **稠密 IETF PLANTS MTC 证明体积缩放（`id-alg-mtcProof = 1.3.6.1.5.5.7.6.67`）**：取代已退役的 256 层稀疏树 `CompressedSmtProof`，追加型高度 8 瓦片树按 `32 B × ⌈log₂(landmark_span)⌉` 对数缩放：

| 单地标窗口内证书规模（`W`） | 包含路径兄弟节点数 | 0 签名 Landmark-Relative `mtcProof` 体积 | Standalone MTC（`CA + 2 Mirrors`，`3 × 2,420 B` `ML-DSA-44`） |
| :---: | :---: | :---: | :---: |
| `256`（`1` 枚高度-8 瓦片） | `8` | **`~300 B`**（`0` 枚 `ML-DSA` 签名） | `~9.7 KB` X.509 总 DER（`mtcProof` `~7.5 KB`） |
| `65,536`（`256` 枚瓦片） | `16` | **`~556 B`**（`0` 枚 `ML-DSA` 签名） | `~9.9 KB` X.509 总 DER（`mtcProof` `~7.8 KB`） |
| `1,048,576`（百万窗口） | `20` | **`~684 B`**（`0` 枚 `ML-DSA` 签名） | `~10.1 KB` X.509 总 DER（`mtcProof` `~7.9 KB`） |
| `16,777,216`（`16.7M` 窗口） | `24` | **`~812 B`（严格 `< 1 KB`）** | `~10.2 KB` X.509 总 DER（`mtcProof` `~8.0 KB`） |

---

## 2. E-RoT（均衡信任根）PoS-BFT 经济模型、优先吊销与资源准入控制

### 2.1 有界单调 BFT 物理墙钟与外部现金流 / EAB 解耦

1. **有界单调 BFT 物理墙钟与槽位解耦（`clock.rs`）**：Simplex 区块高度 `height`（`1, 2, 3, ...`）与物理共识时间戳 `timestamp_unix_ms` 严格解耦。在线 BFT 投票要求 `timestamp_unix_ms > parent.timestamp_unix_ms` 且超前本机时间不超过 `MAX_FUTURE_CLOCK_SKEW_MS = 5_000`（5 秒），历史重放则完全不读 `SystemTime::now()`。代币槽位排放（`wall_slot_emission_slots`）、1 小时 `GasRateState` 窗口、4 小时 `gas_price_urta` 调价步、30 天衰减周期、委员会退出冷却期（L1 `14 天` / L2 `28 天` `unlock_unix_ms`）以及 `StrongBeacon` 收集窗口（`W = 30` 个墙钟槽）均严格按 **2 秒物理墙钟槽**推进；同一 2 秒槽内的突发快块排放槽差为 `0`，绝不膨胀供应量或缩短安全冷却期。
2. **经济自持续与链下法币解耦**：链上协议**零外部法币预言机、零特权 `Sponsor` 角色**。外部需求（跨网 AI 智能体 `PQ-ICCSA`、多云 `mTLS`、`PQ-TKD` 无托管机密密钥派生、`PQ-Auth` 恢复、可验证应用记录押金与 `CQRP` 独立镜像见证）通过两条无许可路径转化为 `RTA` 永久销毁：
   - **链上原生路径**：调用 `BurnRtaForGas { recipient, gas_amount, max_burn_urta }` 将 `RTA` **`100%` 永久销毁**，单向铸入 `recipient.minted_gas`；
   - **Web2 企业代付路径**：任意第三方在链下收取法币，在链上自购销毁 `RTA` 代铸 `Gas`、通过单跳 `TransferGas` 划拨（或退单回收），或签发标准 **RFC 8555 §7.3.4 `HS256` 外部账户绑定（EAB）** / `ShardedOnboardingPool` 代付开户与发证。

### 2.2 参考创世分配（`100M RTA`）、平滑指数排放（`0%` 回收）与双守恒方程

- **主网参考创世供应量**（`MAINNET_GENESIS_SUPPLY_URTA = 100,000,000 RTA`；本地开发网 `Chain::new()` 默认从 `0` 起步；主网创世快照由 `PublicGenesis::validate_mainnet_economics` 与 `rta-cli genesis validate-mainnet` 强制核验 64 名 L1 验证者、三组 L2 门限委员会、质押门槛、系统池储备及归属锁仓）：
  - **30%（`30,000,000 RTA`）** — 首日无私钥 `AccountId::TREASURY_POOL` 链上治理财库储备（`GENESIS_ALLOC_TREASURY_SEED_BPS = 3,000`，由 `G2` 凭审计报告摘要统一拨付生态资助、独立镜像冷启动与 Phase 3 Track A 合规审计）；
  - **22%（`22,000,000 RTA`）** — 生态建设与创世节点运营商（`GENESIS_ALLOC_ECOSYSTEM_BPS = 2,200`，链上 `VestingSchedule` **6 个月悬崖 + 3.5 年线性解锁**）；
  - **18%（`18,000,000 RTA`）** — 核心研发贡献者（`GENESIS_ALLOC_TEAM_BPS = 1,800`，链上 `VestingSchedule` **1 年悬崖 + 4 年线性解锁**）；
  - **15%（`15,000,000 RTA`）** — 早期基础设施与战略支持者（`GENESIS_ALLOC_SUPPORTERS_BPS = 1,500`，链上 `VestingSchedule` **1 年悬崖 + 3 年线性解锁**）；
  - **10%（`10,000,000 RTA`）** — 初始公开流通与做市流动性（`GENESIS_ALLOC_LIQUIDITY_BPS = 1,000`）；
  - **5%（`5,000,000 RTA`）** — 首日无私钥 `AccountId::INSURANCE_POOL` 误签风险准备金种子（`GENESIS_ALLOC_INSURANCE_SEED_BPS = 500`）。
- **纯整数平滑指数排放（无断崖减半、零销毁回流）**：按 2 秒墙钟槽 `s`（每年 `15,768,000` 槽）、每 30 天（`EMISSION_DECAY_STEP_BLOCKS = 1,296,000` 槽）步进衰减（乘子 `EMISSION_DECAY_STEP_MUL = 977,469,294 / 10^9`，半衰期 $T_{1/2} = 2.5$ 年），从初始 $R_{\text{init}} = 1.00\text{ RTA/槽}$ 平滑收敛至永续尾部 $R_{\text{tail}} = 0.25\text{ RTA/槽}$（毛上限 **`3.942M RTA/年`**）。在创世 `81` 个 L2 工作量单元与三水位储备池铸造即封顶（零销毁保守基准）下实铸：Y1 `+10.64M`（`110.64M`, `10.64%`，其中 `2.16M` 充入 `ARCHIVE_POOL`，流通质押激励 `7.95%`）、Y2 `+7.10M`（`117.74M`, `6.42%`）、Y3 `+5.91M`（`123.65M`, `5.02%`）、Y5 `+4.39M`（`133.08M`, `3.41%`）、Y10 `+2.85M`（`149.60M`, `1.94%`）、Y15 `+2.47M`（`162.51M`, `1.54%`）（理论无顶毛排放上界为 Y1 `+14.39M`、Y5 `+7.39M`、Y10 `+4.80M`）。协议彻底取消销毁回流（**`0%` burn recycle**）：一旦年销毁量超过实际铸入五池的排放量，全网即进入净通缩。
- **双守恒方程（每块确定性对账）**：
  - **`RTA` 守恒**：`Supply(h) = Supply(h - 1) + Σ_pools actual_minted_urta(h) - gas_mint_burned_urta(h) - slash_burned_urta(h)`（`BurnRtaForGas` 销毁 `100%` 与罚没金 `50%` 均永久退出总供应量）；
  - **`Gas` 守恒**：`TotalGas(h) = Σ_a (a.minted_gas + a.received_gas) = TotalGas(h - 1) + gas_minted(h) + gas_refunded(h) - gas_consumed(h) - net_deposit_locked(h)`（可退存储押金 `locked_storage_gas` 与治理押金 `locked_governance_gas` 在账户可用 `Gas` 与锁仓槽之间原子划转，不计入消耗）。

### 2.3 「双工作池 + 三水位储备池」铸造即封顶结算（`35 / <=40 / <=15 / <=5 / <=5`）、分源质押与罚没

- **铸造即封顶（Cap-at-Mint，零虚增再销毁）**：
  - **固定 35% `VALIDATOR_POOL` (`6`)**：归属活跃 L1 名册内（`!l1_roster_inactive`）验证者自绑与受托佣金，以及全部委托人的净委托权重（`outbound_delegated - outbound_commission_deduction`）。非系统区块提议者直接获得当槽该池流入最高 `10%` 的打包激励（按 `min(gas_consumed, 100) / 100` 缩放，且硬封顶于 `(gas_consumed * gas_price_urta) / 2`，即使在最低单价 `100 uRTA/Gas` 下自刷交易也必亏至少 `50%`）；
  - **最高 40% `SIGNER_POOL` (`1`)**：每槽按活跃工作量占满编容量基准线性释放 `floor((毛排放 × 40%) × min(active_l2_workload_units, target_l2_workload_units) / target_l2_workload_units)`（默认满编容量基准 `DEFAULT_TARGET_L2_WORKLOAD_UNITS = 160`，可由 `G2` 在 `[16, 1,600]` 治理；创世三委员会共 `81` 单元、缺席停奖空缺与未上线分片份额均不铸造），仅对在任、未禁闭且 `l2_missed_duties < 2` 的委员会成员按 `min(l2_signer_bond_urta, 5 × min_l2_bond) × 工作量单元`（`Root = 1`、`Ica = 2`、`Tkd = 3`）通过独立 `Q64.64` F1 指数计奖（缺席停奖后须附带绑定最新 `StrongBeacon` 的 `ML-DSA-65` `liveness_sig` 重新登记恢复）；
  - **最高 15% `ARCHIVE_POOL` (`2`)**：MTC-CT 归档与独立镜像见证储备池，余额达总供应量 **`2%`**（`ARCHIVE_POOL_CAP_BPS = 200`）水位时停止新铸；
  - **默认最高 5% `TREASURY_POOL` (`4`)**：生态、研发与合规审计链上财库储备池，与保险池共享 **`10%`** 联合治理包络（`TREASURY_POOL_MAX_BPS = 1,000`），且余额达总供应量 **`10%`**（`TREASURY_POOL_CAP_BPS = 1,000`）水位时停止新铸（创世注资 `30%` 期间日常增发为 `0`，未来余额低于 `10%` 水位后自动回补）；
  - **默认最高 5% `INSURANCE_POOL` (`3`)**：PKI 误签风险准备金储备池，余额达总供应量 **`5%`**（`INSURANCE_POOL_CAP_BPS = 500`）水位时停止新铸，另持续接收全部罚没金的 `50%`。
- **原生分源质押、单行锁定佣金与归属期锁仓（`AccountState` 键 `12` / `13`）**：
  - 主网参考最低自绑门槛：活跃 L1 验证者 **`10,000 RTA`**（协议底线 `10 RTA`，受托上限 `inbound_delegated <= 20 × l1_self_bond`，退出冷却 **`14 天`**；治理代理计票单验证者上限 `GOV_VALIDATOR_PROXY_CAP_BPS = 1,500` 即 `15%`）；活跃 L2 门限签名者 **`100,000 RTA`**（开发网 `100 RTA`，退出冷却 **`28 天`**）。在任期间解绑不得跌破生效门槛。
  - 每条委托边为单行 `DelegatedStake { amount_urta, warmup, locked_commission_urta }`：委托与活跃名册内无冷却即时 `RedelegateStake` 均强制校验签名 `max_commission_bps`；存量 `locked_commission_urta` 免疫验证者涨佣，降佣后追加委托自动向下棘轮刷新。
  - `VestingSchedule` 允许锁仓本金参与质押/委托并自由支配 `ClaimStakingRewards` 收益，同时对一切对外扣减强制 `post_tx_own_total >= unvested_floor(now_ms)`（`VESTING_LOCKED`）。
  - **分源精准罚没**：信标垃圾密文罚没 **`1%`**（`SLASH_BPS_BEACON_GARBAGE = 100`）、DKG/投诉故障罚没 **`25%`**（`SLASH_BPS_COMPLAINT_FAULT = 2,500`）、签名/`PQ-TKD` 欺诈罚没 **`50%`**（`SLASH_BPS_SIGNING_FRAUD = 5,000`）；仅扣违约者对应来源的自绑与在途解绑槽（**委托本金永不罚没**），`50%` 永久销毁、`50%` 注入 `INSURANCE_POOL`。

### 2.4 单层 `2/3` 法定人数 `Gas` 定价、双桶准入与 `0-Gas` 优先吊销

- **对称单跳 `Gas` 与防软锁死**：`BurnRtaForGas` 铸入 `minted_gas`（仅可经 `TransferGas` 转出 1 次至接收方 `received_gas`）；所有消费**优先扣减 `received_gas`**，禁止二次转出与反向赎回。`total_gas() == 0` 的持币账户执行 `BurnRtaForGas` 时自动内联铸造并消耗 `1 Gas` 本笔交易费；预注资 `>= 1.0 RTA` 的反事实信箱可通过单签名 `ActivateAccount` 自激活。
- **双桶区块准入（`RFC-005`）与计费矩阵**：桶 1 状态上限 `MAX_BLOCK_STATE_GAS = 32,000 Gas/块`；桶 2 L2 门限订单上限为每身份分片 `16` 笔/块、`X.509` `64` 笔/块、全块总计 `256` 笔。
  - 固定费率：轻量状态交易与 `AnchorTimestampDigest` = **`1 Gas`**；7 天短期 MTC = **`2 Gas`**；标准 MTC / `PQ-ICCSA` = **`5 Gas`**；**证书 / 身份吊销与恢复否决 = `0 Gas`（签发预付，网关 `/acme/revoke-cert` 与 `/pki/iccsa/revoke` 走豁免限流的独立优先通道，并即时重签双层 CRL / 更新轨道吊销状态）**；`PQ-TKD` 身份密钥提取与签名 `SubmitBeaconSeed` 回退 = **`50 Gas`**；门限 `ML-DSA` X.509 短期（7d / 45d 组织）= **`80 Gas`**（基准），标准（90d）= **`120 Gas`**（基准）。
- **单层质押法定人数门控 `GasRateState`（纯整数、零预言机）**：
  - 全网单一 `gas_price_urta`（创世 `10,000 uRTA = 0.01 RTA/Gas`，硬边界 `[100, 10,000,000] uRTA`）：仅活跃 L1 名册验证者通过常驻 `SetReserveGasRateVote` 报价；**参与质押须达全网合格质押 `>= 66.67%`（`GAS_PRICE_VOTE_QUORUM_BPS = 6,667`）** 方可推动价格每 **4 小时**（`7,200` 槽）向质押加权 `50%` 中位数最多步进 `±12.5%`（操纵价格需 `> 1/3` 活跃质押）。
  - 每 1 小时窗口（`1,800` 槽）设宏观防囤积铸造顶 `MAX_HOURLY_GAS_MINT = 10,000,000 Gas/h`，并对未分片 `Ica` X.509 桶超出 `x509_target_gas_per_window`（默认 `10,000 Gas/h`）的部分独立施加 `1×..=4×` 拥堵乘数（受签名 `max_gas` 保护），不影响 MTC 或分片 `PQ-TKD` 费率。
- **标准 ACME EAB 兼容**：ACME 客户端以 `ES256` 或 `ML-DSA-65` 签署账户请求（可选附带 `HS256` EAB），并在 `finalize` 时提交 `ML-DSA-44`（MTC）或 `ML-DSA-65`（X.509）PKCS#10 CSR。

---

## 3. 密码学参数与安全强度估算

下表采用标准 core-SVP BKZ primal uSVP / SIS 口径（经典 `0.292b`，量子 `0.265b`）：

| 子系统 | 环与模数 | 维数 `N` | 密钥 / 噪声分布 | Dealer 数 | 经典 / 量子安全估算 | 实现状态与边界说明 |
| :--- | :--- | :---: | :--- | :---: | :--- | :--- |
| **门限 `ML-DSA`**（`ML-DSA-65`：`dkg`/`stash`/`signer` + `crates/rta-mpc`） | `q = 8,380,417`（23-bit NTT） | `K=6, L=5`（`1280`） | 精确 `U[-4, 4]`（`σ = 2.58`） | `f + 1`（`5` 或 `6`） | **182.2b / 165.4b** MLWE（FIPS 204 L3） | `crates/rta-mpc` 同时包含逐线带 MAC 的 `active` 参考工作进程引擎（`signer_worker.rs`）与硬件加速 128 路位切片 `GF(2^128)` + 1-RTT 后量子 AEAD 16 槽引擎（单槽 `~19.6%` / 16 槽包 `~97%` 命中率、`ExcludeSilent` 自动隔离重试；主网审计前将收敛为单一诚实多数恶意安全位切片引擎）。 |
| **快速 BFT 平面**（`fast_plane.rs`，仅单机 Devnet） | `Q_C = 2^52 - 4095`（52-bit NTT） | `K=L=10`（`2560`） | 精确 `U[-4, 4]`，噪声淹没界 `2^40` | `f + 1 = 22` | **~146.6b / ~133.0b** MLWE · **~144.0b / ~130.6b** MSIS | 仅保留用于单机 Devnet 兼容；多机 `crates/rta-node` 已由 Commonware `simplex` + 面向 `~460 B` `SimplexHeader` 的独立可归因 FIPS 204 `ML-DSA-65` 投票 + 58-query Proven Johnson-Bound（`131.85b`）双层非对称 `43-of-64` Plonky3 `KoalaBear` `FinalityAggregateAir` 地标 STARK 取代。 |
| **Module-MP12 离线 `PQ-TKD`**（`pq_tkd.rs` + `mp12_mpc.rs` + `rta-zk`） | `Q = 2^30 - 2^18 + 1`（30-bit NTT） | `k=6, m_0=12, m_1=30`（`sk=42` 多项式） | 陷门与 IBE `U[-2, 2]`，主动安全不经意 `SampleG`（`sample_g_draws = 1`, `σ_G = 150`, `σ_pre = 64,000`, `β_sk = 480,000`），稠密三元 `tpk` `P(±1)=7/64` | 动态 `t-of-n`（`NodeId > 20`） | **148.0b / 134.4b** MPK 与 FO-IBE · **188.3b / 170.9b** 稠密 `RLWE-2048` `tpk` · **131.70b** Proven Johnson（`58` Q）/ **134.12b** 猜想争议 STARK | **真正离线 FO-IBE + 乐观提取（争议按需触发 `58` 查询 `112 × 4,096` `TkdExtractShareAir`）。** 发送方本地离线加密约 `51.64 µs`（`ValidatedMpk`、0 STARK、0 RPC）；接收方一次乐观提取 `sk_id`（正常路径 0 STARK，本地执行 `[A_0 | B] sk_id ≡ u_id (mod Q)` 与范数界自检）后即可无限次离线解密（约 `59.36 µs`）；`MPK = (rho_A, B)` 跨届重分享逐比特不变。 |
| **Passkey 认证（`cose2`）** | `COSE -7`（`ES256` P-256）+ `COSE -49`（`ML-DSA-65`，**RFC 9964**）+ 可选启用 PQ-Auth `-65570` 混合 | — | OS CSPRNG | — | 真实 NIST P-256（经典）+ FIPS 204 L3（后量子） | `pq_lock` 开启后永久禁止 `COSE -7` 执行**一切**状态修改交易。CLI/SDK 交易默认采用未绑定 `COSE_Sign1`（上下文 `webauthn-cose-49-mldsa65-rfc9964`）；可选启用的 PQ-Auth（`Q4`）支持绑定 RP 的 WebAuthn 断言（`ES256` 与 `-65570` 混合凭证）。 |

离线加密与解密的耗时来自同一台 M1 Pro 上 64 字节消息的成对复测，使用已验证公钥及仓库 test 配置，报告 15 批均值的中位数。[实验方法和数据](research/pq-tkd/README.md)

### 3.1 已实现的信任模型

依赖上文门限相关结论之前，请先阅读：

- **门限执行。** `rta-core --serve --dev-single-host-direct-sign --dev` 运行开发模拟器（必须显式附带 `--dev`）。Simplex 处理有类型的订单、尝试和回执。[Simplex 门限协议说明](threshold-protocol-21.zh-CN.md) 列明独立 MPC 参考模块与守护进程各自支持的功能。 每个调用者最多有一笔在途 TKD 派生。选定成员通过认证 Mesh 交换掩码数据。槽号在每届内独立计数，主密钥使用序号跨届累计。取消的预登记不进入 CRL。已签发证书的撤销按快照高度纳入清单。持份者独立核验 `/rpc/threshold/proofs/{slot}/{call_id}` 的同根证明。未激活的密钥仅允许专门授权的自测。签名者在挑战时限内切换无法提供完整同根证明的数据源。
- **可复现安全估算与外部审计。** 全部 Core-SVP MLWE 估算、`PQ-TKD` 噪声淹没余量与 Plonky3 STARK 安全性均已通过 `python3 -B scripts/verify_lattice_security.py` 可复现核验（支持 `--emit-sage` 导出上游 `malb/lattice-estimator` 脚本）。外部独立第三方密码学审计与 FIPS 140-3 Level 3 HSM / CCADB 合规仍是主网上线前置门槛。

---

## 4. 传输编码与认证格式：`cbor2` + `cose2`

- **P2P 副本 TCP RPC（`crates/rta-core/src/p2p_node.rs`）**：采用紧凑 **RFC 8949 二进制 CBOR** 帧（`cbor2::to_vec`），并封装为 **RFC 9052 / RFC 9964 `COSE_Sign1`**（`alg = -49` `ML-DSA-65`，`external_aad = "RTA-P2P-COSE-V3|" || rpc_nonce`），拒绝未鉴权与重放请求。
- **Passkey 凭证与交易（`crates/rta-core/src/chain_kernel.rs`）**：凭证支持标准 **`COSE_Key`** 规范 CBOR 导入导出（`-7` 为 `kty = 2 / EC2 / P-256`；`-49` 为 `kty = 7 / AKP`，RFC 9964）。每笔交易签名均为经校验的 **`COSE_Sign1`**，覆盖完整带长度前缀的交易摘要及 `external_aad = (chain_id, sender, nonce)`。
- **IETF PLANTS MTC 检查点与静态瓦片（`crates/rta-core/src/mtc_plants/` 与 `crates/rta-node/src/mtc_tiled_store.rs`）**：支持确定性 RFC 8949 规范 CBOR `MtcCheckpoint`、`C2SP mtc-tlog` `checkpoint`/`landmarks` 与 `8,192 B` 不可变高度-8 瓦片。

### 4.1 区块、轻客户端与确定性重放（`RFC-002`）

- **状态根**（`RTA-BLOCK-STATE-ROOT-V8|`）：链 ID、高度、出块时间、父哈希、统一状态根 `state_root`（覆盖 `RTA-STATE-V8|<NS>|` 命名空间的 `StateDb::root()`）、`block_mmb_root`（映射自 `L1HeaderTiledLog` 的 `parent_header_log_root`）、`ct_mmb_root`（双轨 IETF PLANTS 高度-8 瓦片透明日志）、交易 / 待执行系统调用 / 回执根、总供应量 `total_supply_urta`、累计永久销毁量 `cumulative_burned_urta`、流通 `Gas` 总量 `total_gas_supply`、当前生效单价 `gas_price_urta`、失败/过期退还量 `gas_refunded`、物理墙钟槽增量 `emission_slots`（`wall_slot_emission_slots`，`0..=1,800`）、系统操作根 `system_ops_root`、出块随机熵 `block_entropy`（`FastBeacon`）与单块账务根 `accounting_root`（`RTA-BLOCK-ACCOUNTING-V8|`，同时承诺 `pos_seal.randao_reveal` 与 `next_randao_commit`）。轻客户端还会检查高度严格递增、时间戳单调、`emission_slots <= 1,800`（1 小时上限，同槽突发快块为 `0`）、`gas_refunded` 等于失败/过期回执退费之和，以及交易 / 系统操作根与区块体一致。
- **统一状态树与 `StateDb`（[RFC-002](storage-architecture-rfc.zh-CN.md)）**：退役旧版 `merkle.rs` `accounts_root`，收敛为 21 个域分离命名空间（`GLOBAL`、`ACCT`、`DELEG`、`RVOTE`、`CERT`、`IDENT`、`DACME`、`SIGNER`、`COMM`、`SLASH`、`SYSCALL`、`RECEIPT`、`SYSOP`、`THIST`、`BBUF`、`BEACON`、`TKD`、`APPC`、`APPR`、`STKCP`、`TPK`，键格式 `Sha256("RTA-STATE-V8|<NS>|" || canonical_id)`，运行于 `partitioned::p64k`），单根同时支持当前值包含证明（`KeyValueProof` / `Inclusion`）与不存在性证明（`ExclusionProof`）。
- **轻客户端**：`GET /chain/account/{id}/proof`（及多机验证节点 `GET /rpc/account/{id}/proof`、`GET /rpc/cert/{smt_key_hex}/proof`、`GET /rpc/randomness/*`）返回账户/证书/随机信标状态、包含或不存在证明、最新区块头字段及其终局证明（`Simplex` 支持按 `--known-landmark`、`--wots-root` 与 `--trusted-pk` 选择 `Landmark` / `Stark` / `Mldsa65` 三层证明）；`rta-cli verify account-proof --consensus-pk-digest <hex>`（以及 `rta-cli beacon verify` / `verify timestamp-token`）依次校验叶子 → `state_root` → `RTA-BLOCK-STATE-ROOT-V8|` → 签名。
- **不再有块外状态变更**：非直接用户签名的网关与 Simplex 门限动作——全部 **29 类强类型 `SystemOp` 变体**（水龙头/开户/赞助/Gas 铸造、证书与 MTC 日志追加/轮换/清理/吊销/归属、身份绑定与取代、凭证轮换、验证者罚没、`StrongBeacon` 及临时信标批次注册/种子/结算、多主钥 `PQ-TKD` 生命周期/交接/补池/争议操作、后量子 TSA 时间戳锚定、UTC 时间锁归档、`Threshold` 与 `EnqueueGatewayOrder`）——先记入日志再封装入区块（`system_ops_root`）；网关手续费与其操作在同一区块中原子结算。
- 已认证 L1 验证者可通过出块提议系统操作或签名 `SubmitBeaconSeed` 回退交易补交随机信标种子。任意账户对同一摘要重复提交经认证的 TSA 请求均可幂等获取原始锚点。
- **重放**：区块携带完整交易、系统操作、网关手续费与出块熵；`Chain::replay_block` 以记录的高度、时间戳、熵与系统调用回执从父状态重新执行区块，并要求结果与记录完全一致。多机 `rta-validator` 将规范区块持久化至 `ColdCanonicalArchive`，将最近 24 小时见证与证书保存于 `PrunableAuthArchive`，并将永久锚点写入 `LandmarkAnchorStore`（`rta-core` 内存仅保留最近 128 个完整区块与 65,536 个摘要）。限制：重放方需要相同的创世配置（CA 身份、证明者公钥），系统操作仍由运营方授权而非用户签名。

---

## 5. 原型边界与主网演进路线图

| 模块 | 当前多机测试网与模拟器现状 | 主网上线前置条件 |
| :--- | :--- | :--- |
| **BFT 共识引擎** | 多机 `rta-validator` 基于 Commonware `simplex` + 可归因 FIPS 204 `ML-DSA-65` 投票（另有单机模拟器 `FastConsensusPlane`） | 跨地域广域网激励测试网压测 + 外部独立共识审计 |
| **DKG 与门限签名** | `crates/rta-mpc` Profile P2 无发牌方 DKG、硬件 `GF(2^128)` SPDZ MAC、无偏 20-bit FIPS 204 16 槽 Nonce（整包 `~97%` 命中率）与独立隔离副本密钥库（被拒槽 `z` 零泄露） | 全量分布式离线预处理压测与外部独立第三方密码学审计 |
| **传输层机密性** | `rta-node` 采用 `X25519 + FIPS 203 ML-KEM + FIPS 204 ML-DSA`（`ML-KEM-768` / `ML-DSA-65`）后量子混合传输，`rta-mpc` 采用 `1-RTT` 双向后量子 AEAD 流 | 外部协议安全复核与硬件密钥库集成 |
| **持久化与防重放墓碑** | 四支柱 `StorageEngine`（`p64k` QMDB + `ColdCanonicalArchive` / 24h `PrunableAuthArchive` / `LandmarkAnchorStore` + 高度-8 RFC 9162 `L1HeaderTiledLog` + `MtcTiledLogStore`）与 `128 B` `fixed::Journal` WAL（公开测试网启动时存储与密钥库版本号统一重置为 `1`） | 硬件 HSM 单调计数器与物理断电故障全量验收 |
| **MTC 树结构** | `draft-ietf-plants-merkle-tree-certs-09` 高度-8（`8,192 B` 瓦片）`C2SP mtc-tlog` 双轨追加型日志（`Track A log 1..=32768`、`Track B log 32769..=65535`）+ Standalone 与 0 签名 Landmark-Relative X.509 MTC | 浏览器互通联调与 CCADB / Chrome CQRP 根库合规审计 |
| **dACME 域名核验** | 默认公网 DNS `HTTP-01`（私网 SSRF 屏蔽；回环模式仅限 `--dev`）+ 加固的 `dns-01`（泛域名、TC→TCP、CNAME）+ 经单一解析器的 RFC 8659 `CAA`；副本守护进程兼任证明者，每个名称各自达到独立法定数（13 个中的 9 个），与 ICA 签名者分离 | 由分布在独立 ASN 的 L1 验证者出具证明：多视点 DNS / HTTP / CAA 交叉核验与 `TLS-ALPN-01` |
| **区块重放与归档** | 基于保留完整区块（`rta-core` 最近 128 个；`rta-node` 持久化 `zstd` `ColdCanonicalArchive` + 24h `PrunableAuthArchive` + 永久 `LandmarkAnchorStore`）的 `replay_block` | 多运营商归档镜像与外部审计工具链 |
| **网关系统操作** | 由运营方授权、写入区块的 `SystemOp`（水龙头 / 欢迎赠送仅限 devnet 且默认关闭） | 所有状态变更均为用户或验证者签名的交易；不再保留运营方特权铸造操作 |
| **L2 签名者层级** | 链上 `RegisterL2Signer` 与 Plonky3 `KoalaBear` ZK-VSR 重分享（`rta-node` / `rta-zk`） | 认证 HSM 硬件证明与主网准入治理 |
| **WebAuthn Passkey** | CLI/SDK 默认使用未绑定 `COSE_Sign1`；可选启用的 PQ-Auth（`Q4`）支持绑定 RP 的 WebAuthn 断言（`ES256` 与 `-65570` 混合凭证） | 主网级浏览器通行密钥交互体验与外部审计 |
| **可复用密钥离线 IBE** | Module-MP12 真正离线 FO-IBE（`ValidatedMpk` 约 `51.64 µs` 加密 / `59.36 µs` 解密）+ 私有分布式 `SampleG` + 稠密三元 `RLWE-2048` `tpk` + 乐观 0-STARK 提取（争议按需触发 `112 × 4,096` `TkdExtractShareAir`）+ Schur 补陷门 DKG/重分享及离线锚点 STARK | 外部独立第三方密码学审计签字与可编程访问策略 |
| **HSM 托管与审计** | 纯软件原型（`fips_140_3_l3_hsm_attested = false`） | PKCS#11 / FIPS 140-3 Level 3 HSM 集成 + 独立第三方密码学与 WebTrust / ETSI 审计 |

### 5.1 工作进程与注册主钥说明

- 本地 worker 输入使用规范 CBOR。`IssuerJob` 的 5 个整数键和 `CancelTkd` 的订单、决策字段见[接口定义](api-reference.md#63-local-holder-interface)。签名转录的可选键 8 记录换届门限，QSSU 交付头的 20 位元数据分配给版本低 4 位和接收方 16 位。
- 注册主钥按纪元记录槽位上限并固定旧委员会身份。L1 核验两届背书及逐钥公开自测后才开放新池。新委员会签名覆盖挑战和自测输出。补池按新旧两个锚点验证每个保留槽位的开口。详见[运营协议](threshold-protocol-21.zh-CN.md)。
