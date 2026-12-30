# RFC-002：基于 Commonware `QMDB Current`、`MMB` 与 `Archive` 的零历史包袱存储引擎重构规范

**[English](storage-architecture-rfc.md) | [简体中文](storage-architecture-rfc.zh-CN.md)** · [RFC-001 多节点架构](multi-node-architecture-rfc.zh-CN.md) · [白皮书](whitepaper.zh-CN.md) · [协议蓝图](blueprint.zh-CN.md) · [门限 ML-DSA-65](threshold-mldsa65.zh-CN.md) · [PQ-TKD](pq-tkd.zh-CN.md) · [MTC 证书](merkle-tree-certificates.zh-CN.md) · [API 参考](api-reference.md)

- **状态**：已全量落地实施（PR-1 ~ PR-4、`RFC-004` L1 默克尔树区块 `L1HeaderTiledLog` 与冷热分层归档，以及 `RFC-005` `p16m + FourCap` 百亿键级 `StateDb`、`NS_ACCT` 普通账户全面分页、一致性前缀分片 `PQ-TKD` 目录与零索引 `StatelessWitnessValidator` 全部完成并通过验证）
- **适用基线**：`rta-core` / `rta-node`（基于 `commonware-*`；公开测试网启动时存储与密钥库内部版本号将统一重置为 `1`）
- **核心模块**：`crates/rta-core/src/state_delta.rs`、`crates/rta-core/src/mtc_plants/`、`crates/rta-node/src/mtc_tiled_store.rs`、`crates/rta-node/src/storage_engine.rs`、`crates/rta-node/src/consensus_node.rs`、`crates/rta-node/src/validator_rpc.rs`、`crates/rta-node/src/signer_vault.rs`

## 1. 背景与重构目标

在早期多主机原型中，`QmdbMmrStore` 已跑通基于 `commonware-storage` 的落盘与冷启动闭环，但存在六项结构性瓶颈：

1. **每块 $O(|\text{State}|)$ 全量重写放大**：每次提交区块遍历全链状态表重复写入 `QMDB`，且未按周期调用 `prune` 回收已失效日志段。
2. **`4 MiB` 单键值硬上限停机隐患**：单键 `snapshot_checkpoint_key` 与 `ct_leaf_index_key` 随账户与证书规模线性膨胀，超过上限即导致节点停机。
3. **缺乏当前活跃性与不存在性证明，且内存双树冗余**：`qmdb::any` 无法直接证明证书当前仍处于 `Active` 或身份 URI 当前未被注册（`Exclusion`），同时 `rta-core` 在内存中重复维护全量重算的 `merkle.rs`（`accounts_root`）与每叶子展开 256 层的 `SparseMerklePkiTree`。
4. **状态树被大体积区块归档污染**：包含完整 `SimplexBlock` 与 `~142 KB`（`43-of-64 ML-DSA-65`）终局聚合证书的记录混入状态树，既拖慢状态哈希，又需额外维护 `simplex_digest -> height` 二级索引。
5. **未启用 `MMB` 右深折叠与多核并行策略**：固定使用 `mmr::Family`（`ForwardFold`）与单线程 `Sequential`，未利用 Commonware 的 `mmb::Family`（`BackwardFold`）与 `Rayon` 多核并行策略。
6. **跨引擎崩溃窗口错位与裸文本 WAL 脱离混沌仿真**：多组件独立刷盘缺乏统一权威提交点，`rta-signer` 使用 `std::fs::OpenOptions` 裸文本 WAL，无法接入 `deterministic::Runner` 的 `storage::faulty` 半页撕裂压测。

本规范采用 **Clean-Slate 零历史包袱一步到位架构**：解耦四支柱存储引擎、切换增量 `StateDelta` 驱动、升级 `qmdb::current` + `mmb::Family`（三根承诺）、打通 `Strategy` 多核泛化，并建立跨四支柱与 L2 Nonce WAL 的严格断电恢复协议。

## 2. 四支柱存储拓扑架构（4-Pillar Storage Topology）

`StorageEngine<E, S>` 同时对运行时上下文 `E: commonware_storage::Context + Spawner + Supervisor` 与并行策略 `S: commonware_parallel::Strategy` 泛型化（生产进程 `rta-validator` 注入 `commonware_parallel::Rayon`，确定性混沌仿真器 `chaos_sim` 注入 `commonware_parallel::Sequential`）。

```mermaid
flowchart TB
    Exec["Chain::prepare_simplex_block"] -->|"增量 StateDelta + 投机批次"| Engine["StorageEngine<E, S>"]

    subgraph Pillars["Commonware 四支柱持久化层"]
        direction TB
        P1["Pillar 1: 高度-8 RFC 9162 L1HeaderTiledLog + FixedJournal & 双轨 MtcTiledLogStore + Journal (ct_mmb_root)"]
        P2["Pillar 2: ColdCanonicalArchive (StoredCanonicalBlock) + 24h PrunableAuthArchive + 永久 LandmarkAnchorStore"]
        P3["Pillar 3: StateDb (qmdb::current::ordered::fixed::partitioned::Db 64B FixedStateLeafV1) + 双层 ExternalValueStore (Freezer)"]
        P4["Pillar 4: HeadMeta (metadata::Metadata 双 Blob 乒乓 + CRC32)"]
    end

    Engine -->|"Step 1 & 2: 追加区块头哈希与新增 CT 叶并 sync"| P1
    Engine -->|"Step 3: 按 height + simplex_digest 双索引落盘区块与终局证书并 sync"| P2
    Engine -->|"Step 4: 应用投机 MerkleizedBatch + WalCommitMeta 并 commit (★ 权威提交点)"| P3
    Engine -->|"Step 5: 乒乓更新 CommitAnchor 镜像并按 sync_boundary 周期 prune + db.sync()"| P4
```

### 2.1 四大持久化组件职责划分

| 支柱组件 | Commonware 具体类型 | 承载数据 | 核心读写与证明特征 |
| :--- | :--- | :--- | :--- |
| **`StateDb` + `ExternalValueStore`** | `qmdb::current::ordered::fixed::partitioned::Db<mmb::Family, E, FixedBytes<32>, FixedBytes<64>, Sha256, FourCap, P, 32, S>`（`P = 3` `TenBillionScaleStateDb` 或 `P = 2` `StandardP64k`，`16 KiB` 物理页对齐 + `ResidentHeight = 8`）+ 双层 `ExternalValueStore`（`Freezer<E, FixedBytes<32>, Vec<u8>>`：永久写一次归档层 + `s0`/`s1` 双槽交替滚动可变层） | 全部活跃账本状态（21 个 `RTA-STATE-V8` 命名空间：`<= 63 B` 直接内联于 `64 B` `FixedStateLeafV1`；`>= 64 B ..= 1 MiB` 以 `Sha256(raw_value)` 内容寻址存入 `ExternalValueStore`） | 有序日志每次操作占 `129 B`，嫁接高度为 8 时活跃位图占 `32 B`。排除证明携带定长前驱叶，证明路径长度随树变化。投机分叉不写值库。冷读按叶中摘要验证正文，生产模式为已验证正文预留 `16 MiB` 缓存预算。分代压缩每块扫描有限数量的叶子，淘汰旧的可变代，保持 `StateDb::root()` 不变。 |
| **`ColdCanonicalArchive` + `PrunableAuthArchive`** | `archive::prunable::Archive` / `archive::immutable::Archive`（`zstd` 级别 `3`）+ 永久追加式 `LandmarkAnchorStore`（`journal::contiguous::variable::Journal`；`HeadMeta` `META_PREFIX_LANDMARK = 4` 仅保存热窗口裁剪水位） | `ColdCanonicalArchive` 存放外科手术式后量子分离见证后的紧凑 `StoredCanonicalBlock`（体积缩减 `92–96%`）；`PrunableAuthArchive` 仅保留最近 24 小时热窗口（`AUTH_HOT_RETENTION_BLOCKS = 43,200`）内的 `MlDsa65Certificate` 与 `DetachedWitnessBundle`；永久 `L1LandmarkRecord`（58-query `Stark` 或 `QuorumCert`）锚定冷追块与 `< 1 KB` 0 签名地标证明 | 零 Compaction 写放大，按 `height` 与 `simplex_digest` 双索引并受 Window-A 可见性屏障保护；落后超 24 小时的节点通过 `BatchFinalityAuth::LandmarkAnchored` + 无见证 `replay_canonical_block` 无死锁追平。 |
| **`L1HeaderTiledLog`（`parent_header_log_root`）** | 高度-8（`8,192 B` 不可变瓦片）RFC 9162 `L1HeaderTiledLog` + `journal::contiguous::fixed::Journal<E, FixedBytes<32>>`（彻底取代原 `BlockMmb`） | 按高度递增的 32 字节终局区块头叶哈希 `mtc_leaf_hash(b"RTA-L1-HDR|" \|\| SimplexHeader.simplex_digest())`（`leaf_idx = H - 1`） | 单树大一统：跨代祖先终局证明（`< 1.1 KB` `SimplexAncestryProof`）、`< 1 KB` 0 签名地标证明、`/chain/tlog/tile/*` 静态瓦片与 `rta-cli` 离线校验（`< 2 µs`，严格零 `commonware-*` 依赖）共享同一套纯 SHA-256 RFC 9162 代码。 |
| **`MtcTiledLogStore`（`ct_mmb_root`）** | 高度-8（`8,192 B` 不可变瓦片）`C2SP mtc-tlog` 双轨日志存储 + `journal::contiguous::variable::Journal<E, Vec<u8>>`（按 `leaf_ordinal` 定序） | 按块内执行顺序追加的 `AppendedMtcEntry`（`Track A log 1..=32768` 与 `Track B log 32769..=65535` 规范 `MTCLogEntry` 流） | 投机期 `3,104 B` `Copy` `MtcDualTrackFrontier` 实现单机网关与 Simplex 共识 `ct_mmb_root` 逐比特统一；原生提供 `AnchoredMtcInclusionProof`、`C2SP tlog-tiles` 静态瓦片服务与按代退休、后台删除目录。 |
| **`HeadMeta`** | `metadata::Metadata<E, U64, Vec<u8>>` | 前缀 `0..=8`（`5` 已退役）：`0` `GenesisStaticAnchor`（含 `ica_transcript_pk_sha256`）、`1` `CommitAnchor` 镜像、`2` 创世 Simplex 摘要、`3` 分块 `PersistedEngineMtcAux`（多代际 MTC 检查点、地标、轮换与退役区间）、`4` 地标热窗口裁剪水位、`6` 待结算 MTC 元数据、`7` 分页索引标记、`8` 区块头封口瓦片镜像持久化水位 | Left/Right 双 Blob 乒乓覆写 + `CRC32` 校验。 |

`GET /chain/tlog/landmarks` 默认返回最近 8 个地标，按 ID 升序排列。使用 `?after=0` 从头读取，每页最多 8 条。下一页的 `after` 取上一页的最后一个 ID，空页表示结束。CLI 自动翻页。

`HeadMeta` 在 `U64(3,0)` 读取旧版单值锚点。新写入超过 1 MiB 时，该键保存 `MAUX` 和大端 32 位总长度，分块从 `U64(3,1)` 开始，每块最多 1 MiB，总计最多 64 MiB，同步时一并清除多余旧块。恢复先把 MTC 日志物理尾部截至已提交序号，再从锚点重放后缀。核对两轨叶数与根后才更新共同标记。每代 `append.wal` 按帧读取。密钥库元数据 `U64(0,6)` 保存待链上确认的加密补池快照，签名转录可选键 8 保存 epoch 门限。

单机网关重启时核验已保存的根 CA 和签发 CA 证书的签名、委员会公钥及签发者名称。后续签发证书与 CRL 时，沿用这些证书中已签名的主体名称。

### 2.2 已退役的旧结构与三根区块头收敛

- 彻底删除 `crates/rta-core/src/merkle.rs`（旧 `accounts_root`）以及 `storage_engine.rs` 中的 `snapshot_checkpoint_key`、`ct_leaf_index_key`、`simplex_digest_key`、`block_body_key`、`archived_ct_keys`。
- 物理删除 `crates/rta-core/src/smt_ct.rs` 与 `crates/rta-core/src/mtc_cqrp.rs`，将原 256 层稀疏默克尔树全面切换为 `crates/rta-core/src/mtc_plants/`（`draft-ietf-plants-merkle-tree-certs`）、零全表拷贝 `OverlayMap` / `CertRegistryOverlay` 与高度-8（`8,192 B` 不可变瓦片）`C2SP mtc-tlog` 双轨 `MtcTiledLogStore`。
- 区块头升级为 `RTA-BLOCK-STATE-ROOT-V8|`，直接承诺 `(state_root, block_mmb_root, ct_mmb_root)` 三大根（其中 `block_mmb_root` 映射自已取代 `BlockMmb` 的 RFC 9162 `L1HeaderTiledLog` 根 `parent_header_log_root`）；`rta-cli` 保持零 `commonware-*` 依赖。

### 2.3 零索引无状态见证验证模式（`StatelessWitnessValidator`）

`StatelessWitnessValidator<E, S>` 是使用紧凑日志重放已认证区块的库接口。验证节点进程使用带索引的 StateDb。十亿键容量仍是设计目标。

- **见证生成端（`StorageEngine::build_stateless_block_witness` & `attach_stateless_witness_to_bundle`）**：基于父块已提交的 `parent_state_root` 运行确定性两轮 `BlockPrefetchContext` 键发现算法，为 `GLOBAL` 以及本块触及的全部非常驻普通账户、`APPC`/`APPR` 应用行、`DELEG`/`STKCP` 质押行与冷 `NS_BEACON` 归档行提取自验证 `VerifiableStateProof`（`KeyValueProof` 或 `ExclusionProof`），组装为紧凑 `StatelessBlockWitness`（可挂载至本地或离线包的 `DetachedWitnessBundle.stateless_state_witness` CBOR 键 `3`；区块头的任何根都不覆盖该字段，因此验证者拒绝携带它的网络区块）。
- **零索引验证端（`StatelessWitnessValidator::verify_and_apply_canonical_with_detached_bundle` & `rta-validator --verify-stateless-bundle`）**：跨块持有 `0` 个 `PartitionedDb` 分区与 `0` 条常驻普通账户 / 应用行 / 质押行 / 冷信标归档行（`Chain::strip_to_stateless_core`），先针对本地锚定的 `head_state_root` 逐条密码学核验块前状态证明，再独立重算两轮必需键集以拒绝任何漏报或重复注入的恶意见证，随后调用无见证 `Chain::replay_canonical_block_with_prefetch` 复核全部共识与 E-RoT 守恒不变量，并将紧凑状态转移摘要 `StatelessTransitionRecord` 追加写入 Commonware 仅保留 `O(log H)` 峰值的 `qmdb::keyless::variable::CompactDb<mmb::Family, E, Vec<u8>, Sha256, S>`（自动推进 `inactivity_floor` 裁剪历史日志）。`rta-validator --stateless-validator` 同时为内存受限验证节点提供 `P = 2`（`64 MiB` 缓存）极简共识运行画像。

调用方须先验证区块头的终局证明。见证用于核验父状态行，执行后的 QMDB 根取自已认证的区块头。重启时，检查点的高度和区块头哈希必须同时匹配日志。需要完整快照或单机状态证明时，从 StateDb 以非分页模式恢复。分页验证节点直接从 StateDb 提供证明。

离线验证会核对分离的交易见证、系统操作见证数量及其共同的 `witness_subtree_root`。签名网络运行 `rta-validator --verify-stateless-bundle` 时，使用与节点一致的 `--genesis`、`--chain-id` 和包含全部验证人的 `--peers`。本地签名测试网另加 `--dev`。省略创世文件时只支持确定性开发网。输出中的 `verified` 表示见证检查与重放通过，`finalityVerified` 为 `false`。

### 2.4 从地标同步与恢复

`StorageEngine::bootstrap_from_landmark_state_sync` 在新目录中初始化副本。调用方须从本地可信创世配置提供 Simplex 创世摘要和 `GenesisStaticAnchor`，与 `check_genesis` 使用相同的输入。同步端逐条校验外置正文，按已验证的区块头日志核对冷区块及摘要中的根。全归档节点必须获取全部历史区块，裁剪节点从当前信标轮次最早的未结算种子所在块开始保留连续区块，没有未结算种子时仅需链尖。需要分离密文的种子还会同步对应区块的热见证，并核对见证根。缺少必要的区块或见证时同步失败。

MTC 通过条目日志和代际信息重建磁盘瓦片，包括轮换后尚未写入条目的新一代。副本独立管理本地检查点和地标发布缓存。分页预取在填入缓存前验证包含或排除证明。分页核心索引和集合索引按块编码、写入快照。可更新或到期的门限证据写入可回收存储层，永久罚没标记单独保留。

开发期存储布局变更后使用新数据目录。StateDb 和签名节点在恢复前拒绝不兼容的日志布局。压缩运行时日志时，先持久化所有有效记录，再清除失效的元数据，最后裁剪含删除记录的旧日志。

## 3. `StateDb` 21 命名空间规范、`p16m + FourCap` 索引与 `NS_ACCT` 分页

生产模式 `StateDb`（`TenBillionScaleStateDb`）按 32 字节键的前 3 字节 `key[0..3]` 路由至 `16,777,216` 个分区（在 Commonware 每分区 `512` 键溢写阈值内可内联容纳约 `85.9 亿` 键），并以 `FourCap`（`u32`）紧凑编码后续 4 字节 `key[3..7]`，构成 `56-bit`（`7 B`）有序前缀，将单键内存索引开销压降至 `~12 B/键`（多节点单机仿真模式 `SimPartitionedStateDb` 采用 `P = 2` + `FourCap` 以避免在 16 GB 开发机上为多个仿真节点预分配 `1,677 万` 个分区头，且两者的 `StateDb::root()` 与状态证明逐比特恒等）。所有键统一采用 **`Sha256("RTA-STATE-V8|<NS>|" || canonical_id)`**（`FixedBytes<32>`），值编码携带标签与规范键原像。启用 `--app-cache-mb > 0`（`PagedChainCache`）时，无质押普通用户账户（`!is_resident_core_account`）与冷 `NS_BEACON` 归档条目（`TSA|`、`26,880 B` `PublicTimelockKey` 及早于最近 64 轮的 `StrongBeacon`）随 `APPC`/`APPR`/`STKE`/`STKCP` 一并移出常驻内存；`HeadMeta` 前缀 `7`（`PersistedPagedCoreIndex`，以 `16,384` 键分块 `PagedIndexJournalFrame` 快照落盘）记录精确基数，`ChainAuthSnapshot` 则将热 `rpds` 账户树限制在 `<= 16,384` 户并配合无锁持久化树 `64 MiB` 冷 QMDB 缓存（`PersistentColdAuthBase`）工作。

| 逻辑域标签 (`<NS>`) | 键原像 (`canonical_id`) | 值结构 | 轻客户端证明语义 |
| :--- | :--- | :--- | :--- |
| `GLOBAL` | 空串 `b""` | 大小有界的 `GlobalEconomicsState`（高度、时间戳、供应量、销毁/罚没累计、单层法定人数门控 `GasRateState`、`StakeHeader`、奖励舍入余数） | 以每块 $O(1)$ 写开销证明全网实时经济学状态与 `Gas` 单价 |
| `ACCT` | `AccountId`（`16 B`） | `AccountState`（键 `1..=15`） | `KeyValueProof` 证明流通余额、Gas、凭证及按需扩展 `stake`（键 `12`）、`vesting`（键 `13`）、`recovery`（键 `14`）、`validator_consensus`（键 `15`）。`ExclusionProof` 证明账户未注册。[PQ-Auth](verifiable-records-reference.zh-CN.md#pq-auth-设备登录与恢复)凭证键 `4` 绑定 RP，账户键 `14` 承诺守护/策略恢复，账户键 `6` 承诺可选的紧凑 `InlinePqAuthAnchor`（零建表模式 0 内联根密文锚点）。持有证明存放在分离见证中。 |
| `DELEG` | 委托人 16 字节 ‖ 验证者 16 字节 | `0x17` 单行混合佣金委托边 | 保存本金、入账日期（`WarmupRing16`）与混合锁定佣金 `locked_commission_urta`，归零删除。 |
| `STKCP` | 规范 CBOR `[window_id, object]` | `0x18` 检查点 | 证明旧本金和成熟权重，含零值。活动窗口未写入检查点时还需验证当前对象的证明。 |
| `RVOTE` | `validator_account (16B)` | `u64`（归零或移除时 `delete`） | 证明活跃 L1 验证者当前的 `gas_price_urta` 单价选票 |
| `CERT` | `cert_smt_key(issuer_ski, serial_be)`（`32 B`） | `PersistedCertState { owner, record, revocation_date }` | 单键统一证书状态与归属：`KeyValueProof` 证明当前 `Active` 或 `Revoked`；`ExclusionProof` 证明序列号从未签发 |
| `IDENT` | `uri.as_bytes()` | `IdentityRegistration` | 证明身份 URI 当前绑定状态或未注册 |
| `DACME` | `attestation_digest`（`32 B`），或空 `b""` | `u64`（`expires_at_height`，到期即物理 `delete`），或 `0x19` + 治理名录 | 防单次 `dACME` 凭据重放并自动回收活跃集。空原像对应的值证明治理名录中各证明者的公钥。 |
| `SIGNER` | `AccountId`（`16 B`） | `L2SignerRegistration` | 证明 L2 门限签名者认证公钥与 `ML-KEM-768` 公钥 |
| `COMM` | `[slot_tag]`（`1 B`：`Root` / `Ica` / `Tkd`） | `CommitteeEpochState` | 证明三大门限委员会当前 Epoch 成员与 Poseidon2 份额承诺 |
| `TKD` | `0x01 ‖ K`、`0x02 ‖ K`、`0x00` | `0x12` 预算、`0x13` 主密钥记录、`0x14` 目录 | 同一命名空间使用三个值标签（`K` 为 32 字节主钥 ID，目录上限 `2,048` 把主钥），同时支持全局 `Purpose::Identity` 与一致性前缀水平分片 `Purpose::IdentitySharded`（`1..=10` 位前缀、即 `2..=1,024` 个独立分片，活跃分片表承诺于 `TkdDirectorySummary` 键 6）。 |
| `APPC` | 所有者 ‖ 带长度的集合名 | `0x15` 集合 | [可验证记录](verifiable-records.zh-CN.md)的实例、策略序号、行数、托管池和可选派生守卫（键 12）及固定组织模板摘要（键 21）。 |
| `APPR` | APPC 前像 ‖ 槽号 ‖ 带长度的记录键 | `0x16` 记录 | 正式槽 `0x00` 与暂存槽 `0x01` 分别证明，恢复时核对键前像和所属实例。 |
| `SLASH` | `tag (1B) \|\| bundle_id (8B) \|\| slot_idx (4B) \|\| culprit (16B)` | `[1u8]` | 防同一欺诈证据重复裁决罚没 |
| `SYSCALL` | `call_id`（`8 B` 大端） | `PendingThresholdSyscall`（完成后 `delete`） | 证明进行中的终局后门限签名 / `PQ-TKD` 系统调用 |
| `RECEIPT` | `call_id`（`8 B` 大端） | `SyscallReceipt` | 证明已落盘的异步门限签名 / `PQ-TKD` 回执 |
| `SYSOP` | `seq`（`8 B` 大端） | `SystemOp`（打包入块后 `delete`） | 持久化排队待封块的网关系统操作 |
| `THIST` | 记录 ID（`32 B`） | `0x0f` + `Record` | 保留委员会、决定和罚没证据 |
| `BBUF` | `round (8B 大端) \|\| validator (16B)` | `0x10` + `BeaconSeedCommitmentRecord`（`StrongBeacon` 轮次揭盲结算同块立即 `delete`） | 提交轮次、贡献者、高度和规范密文的 SHA3-256 摘要（结算后支持 `ExclusionProof` 验证零状态膨胀） |
| `BEACON` | 子前缀 + `round (8B)` / `unlock_secs (8B)` / `digest (32B)` / `height ÷ 32 (8B)` / `batch_id (8B)` | `0x11` + `BeaconNamespaceEntry`（`StrongBeaconRecord` / `PublicTimelockKeyRecord` 含 `26,880 B` 20-bit 紧凑私钥 / `TimestampAnchorRecord` / `DacmeCheckpoint` / `EphemeralBatch` / `TkdUseReservation` / `PlannedTkdMaster`） | 保存 StrongBeacon 输出、已归档公共 UTC 时间锁密钥、后量子 TSA 时间戳锚点、有期限的 dACME 抽样检查点、临时信标批次、TKD 预留槽位与计划主钥 |
| `TPK` | `tpk_id`（`32 B`） | `0x11` + `BeaconNamespaceEntry::RegisteredTransportKey` | 存储按内容寻址的 `84.5 KiB` Ring-LWE 已注册传输公钥（`RegisterTkdTransportKey`） |

在 `BEACON` 命名空间下，TKD 预留记录的键原像为 `"TKR|" ‖ K ‖ account_16B`，主钥计划的键原像为 `"TKP|" ‖ purpose_tag ‖ generation_be8`。用途标签占 1 字节，代号按大端序编码。

创世原生[分源质押](verifiable-records-reference.zh-CN.md#分源质押)连同 `NS_TPK` 使状态表固定为 **21 个命名空间和 23 个值标签**（退役旧 `NS_REWARD`；`TPK` 共用 `0x11`）。`ACCT` 键 `12`（`stake`）按需存放分源质押、冷却批次、`l2_reward_active` 和两池 `Q64.64` 分红游标（归零自动折叠回 `None`）；`ACCT` 键 `13`（`vesting`）存放可选悬崖/线性归属锁仓；`GLOBAL` 键 `41`（`stake_header`）承诺全网 L1 预热历史、两池 `F1Pool` 指数和治理检查点窗口目录。增量仅包含触及的键（含检查点删除）。恢复前严格核验供应量守恒、在任委员会 `l2_reward_active` 资格、委托边汇总、检查点计数与精确缩放的池内储备。带标签的质押行和编码后的头部各自上限为 4,096 字节。

[团队投票](verifiable-records-reference.zh-CN.md#团队透明投票)复用 `APPC` 键 15–17 记录模块绑定、成员权重槽和活跃总权重。`APPR` 以可选键 13 区分配置、提案、不可改写的选票及可更新的代理槽。账户键 `11` 和 `GLOBAL` 40/9 承诺提案押金。恢复时检查表实例、名册总额、未结计票、选票行数、在途押金和原生窗口。开发期存储封装已更新，请使用新数据目录并成套保留旧快照、日志和密钥。

[协议治理](verifiable-records-reference.zh-CN.md#协议治理)预留六个连续的系统表。交割后，完整 dACME 名录存放在独立的 `DACME` 键下（空原像，值标签 `0x19`），账本快照字段 54 也保留一份。`GLOBAL` 只在可验证记录经济状态字段 11 的运行状态中承诺其摘要，恢复时据此核对名录。APPC 键 22 和正式记录、候选记录的键 14、12 固定存储单价。旧单价的零值省略。启用前重建不兼容的原型快照。 dACME 检查点可选键 5 记录区间内名录变更的生效高度与编号列表。解密授权提案键 20 保存原否决守卫。

[密封投票](verifiable-records-reference.zh-CN.md#密封投票)在可验证记录经济状态键 12、13 记录启用计划和揭晓预算。APPR 保存预约与镜像票据，密封选票只允许一次序号为 2 的揭晓。恢复时核对托管余额、席位、归档坐标、承诺及计票。完整密文由镜像保管。容量账本按键 5、6 分别保存最近和更早的 64 个半日结果，高位字为零时省略。分页缓存与持久化分页索引仅在投票和揭晓阶段常驻相应的时间锁密钥及未揭晓选票，揭晓后或提案关闭时一并释放；投机执行的回滚快照按结构共享这些映射。

在线验证者校验分离的种子见证，并保留密文至结算。重启时从热归档恢复未结算密文，逐项核对 QMDB 承诺。裁剪边界避开进行中的轮次。经认证的冷回放从最终化结算块头读取输出及有序罚没名单，并复核冻结种子根、密钥摘要、贡献者数量和账本根。公共 UTC 密钥永久保存在 `BEACON`。dACME 每 32 个高度在 `BEACON` 下独立保存一个抽样检查点，记录区间首个已最终化块的高度、两层信标和候选节点编号。所有见证池都保留覆盖 14,400 块有效期的检查点，最多 451 个。最后一个可用签发高度过期后，通过 `StateDelta` 删除整个区间的检查点。

## 4. 增量 `StateDelta` 与投机 `MerkleizedBatch` 共识流水线

1. **两阶段执行与投机预备（`Automaton::propose` / `Automaton::verify` / `FinalizedBatch`）**：
   - `Chain::prepare_simplex_block` 通过 $O(|\text{BlockMutations}|)$ 写穿 `DirtyStateTracker` 执行交易与 `SystemOp`（零块前状态全量克隆），生成精确增量 `StateDelta`，并按执行顺序保留同块内多次 CT 变更（如同块签发+吊销双叶子）。
   - `StorageEngine::prepare_speculative_block` 在已提交 `StateDb` 头（或未落盘父分叉投机批次 `parent_batch.new_batch()`）上写入 `StateDelta::to_kv_writes()` 与确定性 `WalCommitMeta`，单次并行 `merkleize` 直接产出精确的 `(state_root, block_mmb_root, ct_mmb_root)` 注入区块头；验块失败或弃块时立即经 `SpeculativeDiscard` 释放未封批次。
   - `FinalizedBatch` 补齐在触发级联前通过 `preverify_ready_children_of` 对已缓冲的子块完成投机预验证，且存储模式禁止静默回退至 standalone `None` 承诺。
2. **零重算终局提交（`Reporter::report`）**：
   - 收到 `Simplex` 终局证书后，`commit_block` 直接应用已缓存的 `MerkleizedBatch`（零二次执行、零二次 Merkle 哈希），自动淘汰同高度或更低高度的分叉兄弟投机批次。

## 5. 五步原子提交序列与 Window A / B / C 崩溃对齐恢复

### 5.1 五步有序刷盘与权威提交点

1. 在修改日志前检查状态值和冷热归档记录的编码长度，核对 CT 根和同高度残留的冷热归档记录。提交任务直接从已验证区块移出见证，只编码一次冷区块。
2. 将 Simplex 摘要追加到全局区块头日志，将 MTC 条目顺序写入 `mtc_journal`。节点托管模式依靠该日志恢复尾部，在封口、轮换和发布检查点时保存双轨快照。独立网关继续同步自己的 `append.wal`。
3. 写入冷区块、热鉴权记录及外置状态正文。并发同步区块头日志、发生变化的 MTC 日志、归档和外置正文存储。所有同步成功后才能继续。
4. 提交包含 `WalCommitMeta` 的 `StateDb` 批次。这是区块的权威持久化点。
5. 每 16 块、提交队列空闲或正常关闭时同步 `HeadMeta`。按 `prune_interval_blocks` 裁剪并执行 `db.sync()`。封口、检查点和维护仍可产生额外的同步写入。

每封口 256 个区块头，节点原子替换 `l1_headers/frontier.cbor` 和高层未满瓦片的 `frontier.tails`。启动时先用高层尾部重算峰值，再核对 `HeadMeta` 对应高度的根，最后按 QMDB 的提交叶数补齐日志。提示文件丢失、超前或损坏时从头重放。若完整重放也无法匹配已提交根，节点会拒绝启动。

离线巡检会检查保留的区块体及其摘要、已封口的瓦片和镜像水位覆盖的瓦片文件。所有活跃状态行都会解码，状态证明采用抽查。

### 5.2 冷启动崩溃对齐矩阵

| 崩溃窗口 | 磁盘特征 | `StorageEngine::open` 与 `commit_block` 确定性恢复动作 |
| :--- | :--- | :--- |
| **Window A** | QMDB 提交前中断，任一归档可能领先 | 日志截断到已提交叶数。重试时对比残留的冷区块；若重试携带见证，也对比见证。冲突返回 `WINDOW_A_ARCHIVE_MISMATCH` 或 `WINDOW_A_HOT_AUTH_MISMATCH`，不推进高度。重试可以携带同一区块的另一份有效证书，它可能来自不同的签名子集或已终局的后代区块。残留的热记录保留自己的证书，以及该证书所认证的摘要。 |
| **Window B** | QMDB 已提交而 `HeadMeta` 落后 | 按已提交序号重放 MTC 日志后缀，从 `WalCommitMeta` 和该高度的归档恢复提交锚点并同步。 |
| **Window C**（Step 5 `prune` 中途崩溃） | 日志剪枝水位已推进，旧段文件删除中断 | Commonware `authenticated::Journal::init` 自动续扫清理中断删除的残留 Blob。 |
| **高于已提交高度的区块** | `pending-blocks` 保存验证者验证过或自己提议的所有区块，并在投票前完成同步 | 在共识启动前重新验证这些区块。Simplex 只记得最后一个已认证区块的摘要，并从它继续，因此即使全部验证者同时停机，网络也能恢复出块。每 16 个高度为一段，段内高度全部提交后删除。 |

## 6. L2 `rta-signer` 定长帧 Nonce WAL 与双 Blob 加密密钥库

`crates/rta-node/src/signer_vault.rs`（`IsolatedSignerVault<E>` / `SignerVault<E>`）全面迁入 Commonware 存储抽象：
- **128 字节 WAL 帧（`WireNonceFrame`）**采用大端序并绑定基于位置与密钥库 `auth_sk_seed` 的 `SHA3-256` 帧认证码（截断为 `32-bit`，`WAL_FRAME_FLAG_MAC_V1`），即使页 `CRC32` 合法也可拒绝本地伪造、乱序或降级帧；单调递增的 `Option<u64>` 回滚高水位栅栏（`IsolatedSignerVault::fence_attested_high_water_exact`，运维恢复命令 `rta-signer --fence-high-water --bundle-floor <N> --tkd-floor <M>`）在虚拟机快照恢复后永久封禁 `0..=floor` 区间内的历史包序号与 TKD 会话号（TKD 栅栏按基础会话号比较，因此同时覆盖其全部重试），同时高频 `PQ-TKD` 运行时变更走增量 `scoped_runtime_wal`（`VariableJournal`）以避免每次会话全量重写 `Metadata`。字节 0–3 为帧版本号（公开测试网启动时重置为 `1`）、类型、密钥槽和标志。字节 4–31 为届次、主编号、子操作号、16 槽累积位图（`rta_zk::threshold::SLOTS = 16`），其中字节 28–31 存放帧认证码。字节 32–127 为密钥标识、请求摘要和绑定摘要。页校验另计。释放前执行追加与同步，同步失败停用密钥库。重启核验持久化高水位并烧掉未完成的预留。详见[Simplex 门限协议](threshold-protocol-21.zh-CN.md)。门限历史在内存中使用共享树节点的有序映射，导入时从认证记录重建到期索引。Metadata 分开加密存放最多 32 包 nonce 和 1,024 批投递种子。工作接口核验投诉签名后仅揭示指定收件人的种子。经验证的检查点清理过期记录。换届原子替换经校验的 ML-KEM 密钥对并清除旧记录。备份擦除仍需独立处理。Simplex 门限协议的加密密钥库键 11 保存 DKG 上下文，日志类型 11–16 分别记录自测投票、尝试投票、离线启动、预处理、创世联署和仅发送者的批次推进。在线库存保存在内存，重启作废。密钥库键 (0,3–5) 保存加密旧份额、待决轮换编号和日志最高届次。前缀 19 保存认证后的分配期限。关闭时回收剩余槽位，投诉材料按独立期限处理。
- **双 Blob 乒乓加密密钥库**：`ChaCha20-Poly1305` + 内存困难型 RFC 9106 `Argon2id`（`64 MiB`, `t = 3`, `p = 1`）加密的密钥库密文（通过 `0600` 权限 `--passphrase-file` 或 `--passphrase-stdin` 解锁；公开测试网启动时密钥库格式版本号将重置为 `1`）存入位于 `0700` 权限 `--vault-dir`（Unix）下的 `Metadata<E, U64, Vec<u8>>`；`IsolatedSignerVault::create` 拒绝覆盖已存在密钥库（`VAULT_ALREADY_EXISTS`），`rotate_epoch` 保证轮换并 `Zeroize` 旧份额具备断电原子性，且存储写故障时优雅中毒（`SIGNER_VAULT_POISONED`）而不 panic。
- 现役和暂存届的 nonce 库存独立存放在 `nonce_stock` 分区。WAL 同步后在内存中移除已消费槽，重启先重放日志再使用库存。元数据同步时更新日志水位，可检测低于该水位的截断，无法发现仅回滚水位之后记录的情形。`dispute_seeds` 分区使用 17 字节键，包含批次标签、完整届次和包编号。每个信封认证完整头摘要和投递路径。未过期的种子跨届保留。TKD 以完整会话编号索引并核验完整决策摘要。PQ-TKD 更名改变了 CBOR 密钥槽名称和存储分区名。所有签名槽共用一个密钥库格式版本。升级时请保留旧密钥库及配套 WAL，在空目录中重新配置签名节点。
- `TkdSession` 的 `sub_slot` 保存主密钥终身单调使用序号（换届不重置），`bitmap` 保存届内真实槽号（每届重置），两者独立防重放。密钥库先同步 WAL，再按需解密目标槽位。在多主密钥隔离模式（`signer_tkd_masters.rs`）中，静态密态 `SLOT` 槽位（每槽约 `80.8 KiB`）落盘存储于每 64 槽分块的 Commonware `Storage` Blob（`VSK1 || epoch || chunk_id || master`），`tkd_slots` Metadata 内仅保留每槽 `20 B` 的紧凑 `SLOT_INDEX`（`tag = 48`，同时兼容旧 `tag = 43` 只读回退），配合内存态 `ScopedMasterRuntime` LRU 缓存（最多 16 把在役主密钥）与零解密过期索引，大幅降低 Metadata 内存与写放大。返回份额前以持久化 `retention_key` 封装并同步保存 `BINDING` 争议凭证；Metadata 同步落盘后回收空分块，物理删除失败时重试。跨届批量交接（`rotate_scoped_masters_batch`）在提交 `vault_meta` 前原子写入所有在役主密钥的新届分块与头记录，随后擦除旧届秘密头与分块，同时严格保留 `retention_key` 封装的旧届 `BINDING` 争议证据直至 `retain_through`。
- 导入多钥时，49 字节键依次包含类型、两个大端 64 位坐标和完整的 32 字节 K。类型 43–47 分别标识槽、份额头、交付绑定、退役墓碑和分配进度。元数据的 32 MiB 解码上限适用于单个值。各主钥共用一条 WAL，按 `(K, session_id)` 计数并防止重放。旧会话使用独立命名空间。
- 槽和份额头使用届内密钥。绑定和分配进度使用独立的持久密钥。检查点按各 `(K, epoch)` 首次确认的分配前缀清理未绑定槽，须严格超过尝试有效期。超过 `retain_through` 才能在同一次同步中移除交付绑定和对应槽。核验外部退役决定后，按 K 检查各届保留期，清理所有届次的记录并写入墓碑。WAL 中的消费记录仍然有效。worker 在一次交接中启用全部在役主钥已核验的新届份额。退役提供逻辑删除。

验证者在打开存储前检查目录标记。标记绑定版本、存储格式、创世摘要和节点公钥。非空目录缺少标记或标记不匹配时拒绝启动。请保留原目录。

## 7. 可验证 RPC 路由与生产调优参数

`rta-validator` 暴露 `--page-cache-mb <MB>`（默认 `256`，即 `16 KiB × 16,384` 物理对齐页 SLRU 共享缓存）、`--app-cache-mb <MB>`（默认 `128`；`0` 表示不分页全内存的可验证记录/质押热行缓存）、`--index-scale <billion|standard>`（`P = 3` `1,677 万`分区 vs `P = 2` `6.5 万`分区，在 16 GB 主机上节省约 400 MiB 内存）、`--enable-collection-index`（按需开启 `SecondaryCollectionIndex` 以服务 `/rpc/app-list/*`，纯共识验证节点默认关闭）、`--stateless-validator` / `--verify-stateless-bundle`、`--runtime <tokio|iouring>`（Linux `io_uring` 后端）、`--scrub-storage`（离线全量密码学完整性巡检）、`--archive-mode`（永久保留全历史 `ImmutableArchive`）与 `--threads <N>`（`commonware_parallel::Rayon` 线程池与 `StateDb` `init_concurrency`），支持基于地标锚定与 `OpsRootWitness` 预认证的 QMDB + `ExternalValueStore` 快速状态同步（`StorageEngine::bootstrap_from_landmark_state_sync`），并在 `validator_rpc.rs` 提供同构 JSON / CBOR **自验证锚定证明载荷**与三层终局证明（`Landmark` / `Stark` / `Mldsa65`；账户、证书和状态条目使用 `StateProofEnvelope`，区块头与 MTC 响应携带 `anchor_height`、`block_summary`、`certified_digest`、`certificate` 与 `simplex_block`；无状态 `rta-gateway` 经 `/chain/*` 自动故障转移代理）：

- `GET /rpc/app-list/{owner}/{slug}?slot=0|1&limit=1..256&after_hex=<cursor>`（网关：`/chain/app-list/{owner}/{slug}`）：基于按需启用的 `SecondaryCollectionIndex`（`--enable-collection-index`）提供按 `record_key` 字典序分页的集合记录枚举，每条记录附带自验证 `StateDb` `Inclusion` 证明。
- `POST /rpc/archive/retrievability-proof`：`FastBeacon` 随机种子驱动的 `ARCHIVE_POOL` 可检索性证明（`ArchiveRetrievabilityChallenge` -> `ArchiveRetrievabilityProof`），同时核验 `ColdCanonicalArchive` 历史规范区块体（锚定至 `L1HeaderTiledLog`）与 `256-bit` 均匀 `StateDb` + `ExternalValueStore` 前驱完整值原像（仅对 `--archive-mode` 全历史归档节点开放，裁剪模式验证节点直接返回 `503 ARCHIVE_POR_DISABLED`）。

- `GET /rpc/account/{id}/proof`（网关：`/chain/account/{id}/proof`）：返回自验证账户 `StateDb` `KeyValueProof`（存在时附解码账户状态）或 `ExclusionProof`（未注册）。
- `GET /rpc/cert/{smt_key_hex}/proof`（网关：`/chain/cert/{smt_key_hex}/proof`）：返回自验证证书 `KeyValueProof`（直接证明当前为 `active` 或 `revoked`）或 `ExclusionProof`（证明 `never_issued`）。
- `GET /rpc/state/proof/{state_key_hex}`（网关：`/chain/state/proof/{state_key_hex}`）：任意 32 字节 `RTA-STATE-V8` 状态键的通用存在/不存在自验证证明。
- `GET /rpc/randomness/{latest,{height},round/{round}}`（网关：`/chain/randomness/*`）：自验证后量子 `drand` 级随机信标载荷（经 `NS_GLOBAL` 锚定的实时 `FastBeacon` 与经 `NS_BEACON` 锚定的 `StrongBeaconRecord`）。
- `GET /rpc/timelock/utc/{unlock_unix_secs}[?key_id=<hex>]`（网关：`/chain/timelock/utc/{unlock_unix_secs}[?key_id=<hex>]`）：受 BFT 物理时钟门控的公共 UTC 时间锁密钥查询（到点前返回 `425 Too Early` + `Retry-After`；`PublicTimelockKeyRecord` 归档入 `NS_BEACON` 旧键 `"TL|"` 或按主密钥隔离键 `"TL2|" || K || secs` 后返回 `200 OK` + `Cache-Control: public, max-age=31536000, immutable`）。链上多主密钥目录与记录存储在 `NS_TKD_KEY`（`id = [0]` `TkdDirectorySummary`、`id = [1, K]` `MasterBudget`、`id = [2, K]` `TkdMasterRecord`）。
- `GET /rpc/mmb/block/{leaf_idx}/proof`（网关：`/chain/mmb/block/{leaf_idx}/proof`）：自验证 RFC 9162 `L1HeaderTiledLog` 包含证明（取代已退役的 `BlockMmb`），直接锚定至终局头块的 `parent_header_log_root`（对应 `RTA-BLOCK-STATE-ROOT-V8|` 摘要中的 `block_mmb_root`）。
- `GET /rpc/mmb/ct/{leaf_idx}/proof?track={track-a|track-b}[&log={log_no}]`（网关：`/chain/mmb/ct/{leaf_idx}/proof?track={track-a|track-b}[&log={log_no}]`）：自验证按轨 `AnchoredMtcInclusionProof`（RFC 9162 / IETF PLANTS §4.4 子树包含证明 + 姊妹轨道树头 + `historical_generations_digest`），直接锚定校验终局区块头的 `ct_mmb_root`；同时 `GET /rpc/mtc/{track}/{log_no}/*`（网关：`/mtc/{track}/{log_no}/*`）提供 `c2sp.org/signed-note` 检查点、地标、一致性证明与 `8,192 B` 不可变瓦片（区分 `immutable` 与 `no-store` `Cache-Control` 响应头）。

<a id="recovery-of-imported-tkd-masters"></a>

## 已导入 TKD 主钥的恢复

签名节点分批回放 WAL，按主钥用稀疏位图保留会话、终身序号和届内槽位的精确占用历史。仍需读取完整日志。打开旧库时，将地址坐标 0 的 `VSI1` 整表原子迁移为按物理块编号加一寻址的 `VSI2` 页，每页至多 64 条。升级前备份，迁移后旧读取器不能打开分页索引。过期时只重新编码受影响的页，底层元数据仍需同步。索引持久化后，物理分块删除失败会记录 `TKD_CHUNK_CLEANUP_PENDING`。检查点先清理同一高度到期的新格式和旧 K0 绑定，再持久化高度。孤块仍在磁盘时，worker 也能启用已终局的新届次或补槽结果。检查点、换届、补池协调和冷启动重试前均重新核对当前与暂存索引，保护已复用的文件名。

写入端逐槽认证开口，每批至多 64 个加密槽，先同步分块再发布独立的头部和索引。启动时优先处理持久退役墓碑，再加载残留绑定。按槽的留存索引及未绑定槽前缀索引使检查点无须遍历存活交付。切换届密钥前，持有人为有效争议期内的每次交付保存可验证证明，以持久留存密钥保护，并绑定决策、份额输入和原始输出。缺少必要输入的旧交付会使换届推迟到有效期结束。引用或元数据错误会中止操作。新届次提交后若旧争议输入无法删除，持久化队列会保留该文件，worker 返回 `ROTATION_COMMITTED_CLEANUP_PENDING`。下次换届协调先清空队列，再报告就绪。元数据同步失败需要重新打开密钥库。

即使纪元号不变，启动时也会按已提交的空密钥库清理旧版槽位和分块文件，保留已认证的争议证据。AEAD 认证候选池输出、原锚点及槽位上下界。元数据 `(0, 8)` 封装旧版候选池边界，删除失败的证据文件记入 `(0, 7)`，重新打开或清扫时重试。

工作节点按密钥头盘点已安装主钥，独立于使用计数。尚在争议期的退役主钥通过终局证明补取。没有在役注册主钥时，可用[仅含传输材料的候选文件](threshold-protocol-21.zh-CN.md)换届。信标工作节点返回掩码响应前，先把唯一允许的挑战持久化到加密头部键 14，再用键 13 保存已签清单摘要。
