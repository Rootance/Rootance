# 用可验证记录在 Rootance 上开发应用

[English](verifiable-records.md) · [运行示例](#运行示例) · [Rust 客户端](../sdks/rust/README.md) · [HTTP 与 CBOR](api-reference.md#verifiable-records) · [协议参考](verifiable-records-reference.zh-CN.md)

如果安装包和校验值都来自同一个镜像站，更新程序怎么知道下载的确实是发布者指定的文件？一种做法是让发布者用自己的 Rootance 账户登记文件摘要。更新程序先验证链上记录，再计算下载文件的摘要，二者一致才安装。

这篇指南带你实现更新程序中的发布和校验逻辑。你会创建集合、签名发布两个版本、处理一次写入冲突，并验证客户端能拒绝旧文件。同样的方法也适用于用户名目录、设备登记和配置分发。

**可验证记录（Verifiable Records）**是 Rootance 提供的**可验证应用记录与守卫策略**接口。你可以发布记录，并指定谁有权修改它。应用定义记录键、数据格式和业务含义。Rootance 检查签名、版本和集合规则，将结果写入账本。任何人都能读取公开数据，删除记录后仍能从历史交易看到原文。安装包、私信、个人证件和密钥等内容应保存在链下。

## 运行示例

安装 Rust 和 Cargo 后，在 Rootance 仓库根目录执行以下命令。

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo run --locked --profile ci -p rta-records --example release_digest
```

[`release_digest.rs`](../sdks/rust/examples/release_digest.rs) 会启动只监听本机的网关，在临时账本中启用应用记录，创建发布账户并划入测试用 Gas。你无需准备远程节点、账户或密钥。进程退出时网关随之关闭。首次运行会编译节点依赖并准备测试用的创世数据。

| 操作 | 账户 nonce | 预期记录序号 | 结果 |
|---|---:|---:|---|
| 创建 `releases` 集合 | 1 | — | 读回并保存集合引用 |
| 在 `stable` 发布 `release one` | 2 | 0 | 验证序号 1 |
| 误以为 `stable` 为空，尝试插入 | 3 | 0 | 拒绝冲突写入，序号仍为 1 |
| 在 `stable` 发布 `release two` | 3 | 1 | 验证序号 2，拒绝旧文件 |

每次运行的账户和区块高度可能不同。看到 `Rejected stale write`，说明过期写入没有覆盖已发布版本。看到 `Rejected old file`，说明用**新记录**校验时，客户端拒绝了旧文件。如果镜像站同时返回旧文件和一份曾经有效的旧证明，客户端还需要检查证明高度和版本是否足够新。

可以先改动 `main` 中的 `second`，或修改 `KEY` 换一个发布渠道。接入真实文件时，把文件原始字节交给 `publish` 和 `verify_download`。发布私钥只保存在发布端。

## 集合与引用

一个账户可以创建多个有名字的集合，每个集合按键保存记录。集合描述符定义谁能写、记录如何变更、谁为存储锁定 Gas。轮换账户凭证不改变命名空间。`sys:` 前缀由协议保留。

| 字段 | 发布示例 | 发布端与读取端的约定 |
|---|---|---|
| 命名空间 | `self:<AccountId>` | 从可信渠道取得发布者的[账户 ID](account-id-design.zh-CN.md)。 |
| 集合名 | `releases` | 满足 `[a-z0-9][a-z0-9_-]{0,31}`。 |
| 记录键 | ASCII 字节 `stable` | 长度为 1–128 字节。只有放入 URL 时才转成小写十六进制 `737461626c65`。 |
| `schema_id` | 对 ASCII 字符串 `example.org/release-sha256/v1` 求 SHA-256 | 双方用约定的 32 字节标识符识别数据格式。 |
| `body` | 文件的 SHA-256 摘要 | 存储 32 字节原始摘要。计算前不要给文件末尾额外添加换行。 |
| `attrs` | 空列表 | 可为策略提供至多八个带类型的属性，合计编码长度不超过 512 字节。 |
| `expires_at_unix_ms` | `0` | 永久有效。若为正数，按已终结区块的时间判断，到期的那一毫秒仍然有效。 |

**整个编码值**最多 4,096 字节，包含标签、键、元数据和正文。集合还可以设置更小的上限。对于大文件，双方应约定摘要算法和链下获取方式。更改正文编码时，分配新的格式标识符并明确更新读取端。

按应用的查询需求来设计键。以 `stable` 为键，客户端就能直接查询稳定渠道的当前版本。若还要按构建编号验证历史版本，可以为每个构建编号另存一条不可覆盖的记录。需要搜索时，可以先用链下索引找到键，再逐条按键验证结果。

每个键有两个槽位。**正式槽位**保存已发布的值或吊销标记。支持延时更新的集合还可以在**暂存槽位**保存候选值。这个发布示例只使用正式槽位。

### 创建集合并固定引用

示例用 `rta_records` 的 `reference` 和 `request` 构造请求。下文代码片段沿用[示例的导入和辅助函数](../sdks/rust/examples/release_digest.rs)。

```rust
let install = request(
    reference(owner, TABLE, 0, 0),
    RecordAction::CreateAppCollection {
        mutation_mode: MutationMode::MonotonicSeq,
        bond_mode: BondAccountingMode::RecordCreatorPayer,
        vault_bond_gas: 0,
        org_template: None,
    },
    20,
);
```

先[签名并提交](#签名并提交)请求。随后构造 `AppQuery`，使用同一所有者、`slug: TABLE.into()` 和 `key: None`，读取并验证集合描述符。示例中的 `checked_ref` 检查是否只有所有者能写入，并核对变更模式、出资模式和初始策略。保存返回的 `CollectionRef`，随客户端配置一起分发。

创建时实例号和策略序号均填零。Rootance 分配非零的 `instance_id`，`policy_seq` 从 1 开始。后续写入都要指定两者。删除后同名重建会改变实例号，更新策略会递增策略序号。遇到变化时，先核实新规则再迁移客户端，不能直接改用网关返回的最新引用。

### 按版本发布记录

```rust
let value = RecordInput {
    record_key: KEY.to_vec().into(),
    expected_seq_no: seq,
    schema_id: digest(SCHEMA).into(),
    expires_at_unix_ms: 0,
    attrs: vec![],
    body: digest(file).to_vec().into(),
};
let update = request(target.clone(), RecordAction::PutAppRecord { value }, 20);
```

两个槽位都为空时，首次插入使用 `seq = 0`。更新时填写已经验证的**当前** `row.seq_no`，写入成功后由链上递增。两个写入者以同一序号更新记录时，只能有一个成功。如果另一方先写入，重新读取状态，确认原来的修改仍适用后再签名。

下面几个数值分别解决不同的问题。

| 字段 | 作用范围 | 从哪里取得 |
|---|---|---|
| `nonce` | 同一发送者的所有签名交易 | 账户的下一个交易序号。多个进程共用账户时需协调分配。 |
| `expected_instance_id` 与 `expected_policy_seq` | 集合实例及其授权规则 | 已验证的集合描述符。 |
| `expected_seq_no` | 单条正式记录 | 已验证的记录序号，首次插入用零。 |
| `min_height` | 客户端能接受的最低证明高度 | 可信检查点和客户端上次接受的高度。 |

### 签名并提交

```rust
request.access_set(owner)?;
let tx = sign_passkey_tx_for_chain(
    &chain_id,
    owner,
    CREDENTIAL,
    nonce,
    SystemPrimitivePayload::Records { request: Box::new(request) },
    Some(&sk),
    None,
);
let response = client.submit(&tx)?;
```

这里的 `request` 是创建或更新请求，`CREDENTIAL` 标识账户已登记的 ML-DSA-65 凭证，私钥 `sk` 留在发布端。`access_set` 在本地检查请求结构，授权和余额在链上执行时核验。构造函数 `request(...)` 的最后一个参数是签名确认的**单笔 Gas 扣款上限**，示例设为 20。

单机示例等待 `status = "finalized"`。Simplex 网关对已排队或重复提交的交易可以返回 **HTTP 202**。保存 `tx.signing_digest()`，将交易标为待确认，再用已终结的证明确认预期状态。请求超时也可能意味着结果未知。示例中写入已明确失败，而且只有一个进程使用该账户，因此能再次使用 nonce 3。

## 独立验证

用客户端自己的配置构造查询。只有发布端需要账户私钥。拿到预期链 ID、共识信任锚、发布者的集合引用和文件后，任何人都可以运行读取端。

```rust
let query = AppQuery {
    owner: target.ns_owner.clone(),
    slug: target.collection_slug.clone(),
    key: Some(KEY.to_vec().into()),
};
let view = client.read(&query, min_height)?;
```

`LocalClient::read` 验证区块终局性，并在**同一状态根**下验证集合描述符、正式记录和暂存候选。低于 `min_height` 的证明会被拒绝。接下来由应用完成 `verify_download` 中的检查。

1. 比对集合描述符、固定引用和预期权限。集合不存在时拒绝安装。
2. 要求 `view.state == Some(AppRecordState::Active)`，只取 `view.formal` 中的正式值。示例的发布集合还要求没有暂存候选。
3. 核对最低发布序号、格式标识、永久有效期、空属性和 32 字节正文。在安装前将正文与下载文件的 SHA-256 摘要逐字节比较。
4. 保存本次接受的高度和序号。首次使用时提供近期可信检查点。如果应用对数据时效有要求，请通过独立渠道定期刷新检查点。旧证明也可能通过签名验证。

| 已验证的记录状态 | 在该高度能得出的结论 |
|---|---|
| `AbsentAtHeight` | 两个槽位都为空。这个键以前可能存在过。 |
| `StagedOnly` | 只有待生效的候选，还没有正式发布的内容。 |
| `Active` | 正式记录有效。支持暂存的集合可以同时有下一个版本的候选。 |
| `Expired` | 已终结区块的时间超过有效期。即使记录仍在，也应停止使用。 |
| `Revoked` | 记录已经吊销，保留了墓碑，不能当作空位重新登记。 |

只查描述符时，`state` 为 `None`。HTTP 200 可以携带有效的不存在证明。网络错误或验真失败时，无法据此判断记录是否存在。

## 接入自己的应用

Rootance 目前是测试网原型。先确认目标网络已启用所需能力。应用记录需要在[网络初始化](verifiable-records-reference.zh-CN.md#启用与兼容)时配置，单独启动开发网关不会自动启用。接入已有网络时，用已登记的凭证、可用 Gas 和账户 nonce 管理逻辑替换示例中的模拟器初始化和测试拨款。

Rust 项目如果与 `rootance/` 目录并列，可以从同一份源码引用下面的依赖。SDK 随工作区提供。这些依赖覆盖客户端、协议类型和示例使用的编码与摘要函数。

```toml
[dependencies]
rta-core = { path = "../rootance/crates/rta-core", default-features = false }
rta-records = { path = "../rootance/sdks/rust" }
cbor2 = "1"
fips204 = "0.5"
sha2 = "0.11"
```

用 `GET /chain/account/{id}` 查询余额和交易序号。单机和多机部署都返回 `total_gas` 和 `tx_nonce`。使用前请验证 `GET /chain/account/{id}/proof` 返回的[账户证明](api-reference.md#isomorphic-account-certificate-and-state-proofs-accountproofresponse-certproofresponse-stateproofenvelope)。没有在途交易时，下一个 nonce 等于已验证的账户交易序号加一。

签名逻辑应当独立管理。示例通过 `fips204` 生成临时密钥。真实应用应接入账户已登记的签名器，授权前确认链 ID、目标集合、动作和扣款上限。

### 先配置信任锚

通过独立渠道取得预期链 ID、近期已验证高度和共识信任锚。验证 Simplex 验证者签名时，可将可信且已排序的验证者公钥列表传给 `compute_simplex_validator_set_digest`。单机模拟器使用共识公钥摘要。两者都填入 `SimplexVerifierTrust::pinned_validator_set_digest`。其他证明类型可能还需要可信的地标锚等配置，具体见 [API 参考](api-reference.md#isomorphic-account-certificate-and-state-proofs-accountproofresponse-certproofresponse-stateproofenvelope)。

```rust
let trust = SimplexVerifierTrust {
    pinned_validator_set_digest: Some(&pin),
    ..Default::default()
};
```

不要从待验证的证明里取出信任锚再用于验证这份证明。客户端配置还应指定命名空间、集合名、实例号、策略序号和支持的数据格式。示例在隔离账本中创建集合后立即验证并取得初始描述符。

### 通过 HTTP 读写

`LocalClient` 只连接本机回环地址。连接远程网关时，使用能验证服务端身份的 HTTPS 客户端，并设置超时和响应大小上限。用 `AppQuery::path` 构造路径。下列路径中的 `<AccountId>` 需要替换为发布者的实际账户 ID。

```http
POST /chain/tx
GET /chain/app/collection/self:<AccountId>/releases/proof
GET /chain/app/record/self:<AccountId>/releases/737461626c65/proof
```

提交时使用 `rta_core::wire_codec::WireFormat`：`WireFormat::Cbor.encode(&tx)` 配 `Content-Type: application/cbor`，或 `WireFormat::Json.encode(&tx)` 配 `Content-Type: application/json`。每次 HTTP 交互必须严格保持单一格式：若将 `?format=cbor` 或 `Content-Type: application/cbor` 与 `Accept: application/json` 混用，服务端会返回 `406 Not Acceptable`。拿到响应字节后，使用本地构造的查询和信任配置验证。

```rust
let proof: AppProof = WireFormat::Cbor.decode(&bytes)?;
let view = proof.verify(&query, chain_id, &trust)?;
if view.height < min_height {
    return Err("stale release proof".into());
}
```

从 `rta_core::records` 导入 `AppProof`。使用 JSON 时改用 `WireFormat::Json.decode(&bytes)?`（或 `AppProof::from_json(&value)?`）解码，后续验真和业务检查相同。其他语言可按[接口契约](api-reference.md#verifiable-records)实现，并用[互操作向量](verifiable-records-reference.zh-CN.md#互操作向量)校对。

**一次决策依赖多条记录时**，例如读取清单和分片，向 `read_many(&queries, min_height)` 传入 1–17 个不同的查询。远程调用用 `AppQuery::batch_path` 和 `AppProof::verify_batch`，确保所有记录属于同一个已终结区块。`split_batch` 只拆分证明。如果先读了清单才知道分片的键，批量查询时要把清单一起读回来。清单有变就重新开始。

读取记录时，新发布的版本可能已覆盖你提交的值。要**证明某笔交易确实上链**，先取得交易所在的 Simplex 区块高度和从零开始的序号，请求 `GET /chain/tx/{height}/{ordinal}/proof?format=cbor`。用 `rta_core::light_client` 的 `verify_tx_proof_wire`（或 `verify_tx_proof_cbor`）验证，再比对链 ID、高度和序号，确认 `entry.tx_id() == tx.signing_digest()`。查询当前值仍需记录证明。

## 设计自己的集合

写入第一条记录之前，先按业务选择变更规则。

| 业务需求 | 变更模式 | 实现要点 |
|---|---|---|
| 每个构建编号对应一个固定摘要 | `ImmutableOnce` | 已占用的正式槽位不能覆盖。需要长期绑定时，采用永久记录，省略活跃记录删除规则。 |
| 发布渠道指向最新构建 | `MonotonicSeq` | 每次 `PutAppRecord` 前先读取序号。记录被物理清理后，再插入会重新计数。 |
| 登记设备或成员资格 | `RevocableClaim` | `RevokeAppRecord` 清除正文并保留墓碑，墓碑期至少 30 天（外加 7 天付款人优先清理窗），期间同键不可覆盖；主键应附带独立设备或声明后缀而非裸 `AccountId`，每次使用前都要检查状态。 |
| 配置变更要留出复核时间 | `TimelockStaged` | 每个键只有一个暂存候选槽（`StageAppRecord`）；共享配置键应收紧 `write_guard`，开放多主体提议时应按提交者派生子键以防单槽占坑。延时结束后还需携带准确的候选 ID 提交 `ActivateStagedAppRecord` 才会生效。 |

### 要求多方共同授权

例如，用户名服务可以要求应用和用户共同签名才能注册，过户时由新旧号主共同签名。把号主放入有类型的属性，链上规则就可以检查它。读取端还要从正文重新计算键和属性，拒绝内容不一致的记录。

1. 用 `ApplyAppBlueprint` 安装自定义 `VerifyGuard` 规则。一笔交易可以原子创建 1–8 个集合和最多 16 条初始记录。写入、吊销或删除、否决分别配置。`UpdateAppPolicy` 要求集合由所有者出资；`MonotonicSeq` 与 `RevocableClaim` 集合支持在非空状态下热升级守卫策略（`ImmutableOnce` 与 `TimelockStaged` 集合仍须先清空）。
2. 如果规则依赖一条成员记录，将 `reference.record_key(FORMAL_SLOT, key)?` 放入 `projection.read_deps`，在 `read_collections` 对应位置填入精确的集合引用。按规则约定的顺序最多声明四个不同的正式记录键。
3. 签名前填好 `projection.co_signers` 和 `projection.raw_signers`。每组最多八个不同主体，分别按账户字节和裸公钥摘要严格升序排列。各方先核对业务意图，再用相应的签名上下文签署同一交易 ID。按声明顺序附加签名见证。

可对照 [dMsg 用户名和设备实现](../sdks/rust/src/dmsg.rs)、[联署与验真测试](../sdks/rust/tests/dmsg.rs)和[授权规则](verifiable-records-reference.zh-CN.md#有界策略)。

### 估算手续费和存储押金

创建集合每个收取 5 Gas，另计存储押金。写入或暂存的手续费为 `2 + ceil(B / 1024) + 依赖数` Gas。`B` 是计费编码的字节数，包含外层结构，扣除押金字段。例如，计费长度为 256 字节、无依赖时，手续费为 3 Gas。按默认每 Gas 128 字节计算，首次写入一条永久普通记录还要锁定 `2 × ceil((256 + 128) / 128) = 6` Gas。自行出资的写入者需要准备 9 Gas。

`RecordCreatorPayer` 由写入者承担记录押金（团队治理写入业务表时建议优先选用 `CollectionVault`，避免触发执行的个人垫付押金并取得 `bond_payer` 归属），`CollectionVault` 从预先充值的集合托管池中锁定押金。释放的押金退回原付款人的接收 Gas 余额或原托管池。发送者签署的 `max_debit_gas` 需要覆盖手续费和本次净新增锁定额。初次建表并由所有者写入时，可用 `quote_owner_inserts_at_rate` 和目标网络的存储费率估算。候选记录和吊销预留规则见[费用与清理](verifiable-records-reference.zh-CN.md#记录生命周期费用与押金)。

## 常见问题

| 现象 | 处理方式 |
|---|---|
| 应用操作不可用 | 确认目标网络的启用计划和所选网关支持的操作。 |
| `record write conflict` | 重新验证两个槽位，检查序号、只写一次限制、吊销状态和待生效候选。 |
| 实例号或策略序号变化 | 暂停签名，向应用发布者核实是否发生了迁移。 |
| 写入被拒绝 | 按已验证的规则核对凭证、联署、必需属性、有效期及依赖顺序。 |
| 记录过大或超过扣款上限 | 测量完整记录的编码长度，检查可用 Gas 和托管池余额，重新报价后再请求授权。 |
| HTTP 202、超时或提交中断 | 在构造替代交易前，核对交易 ID、发送者 nonce 和已终结状态。 |
| 证明过旧或无法验证 | 保留上次可信检查点，使用相同的信任配置更换网关。遇到 HTTP 503 时整批重试读取，Rust 客户端最多尝试三次。 |

## 更多应用场景

- 通过成员记录和[条件密钥派生](verifiable-records-reference.zh-CN.md#条件密钥派生)控制加密文件的访问。撤权无法收回已交付的密钥。
- 在支持该能力的测试网上，[核验组织声明并申请证书](verifiable-records-reference.zh-CN.md#组织认证与证书签发)。
- 使用 Rust、浏览器和移动端示例接入[设备登录与账户恢复](verifiable-records-reference.zh-CN.md#pq-auth-设备登录与恢复)。
- 让[团队表决配置变更](verifiable-records-reference.zh-CN.md#团队透明投票)，或用[密封投票](verifiable-records-reference.zh-CN.md#密封投票)推迟公开选项。全网决策另见[协议治理](verifiable-records-reference.zh-CN.md#协议治理)。
