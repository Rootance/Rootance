# QVSP · 可验证应用状态与策略原语

[English](qvsp.md) · [线格式](api-reference.md#qvsp) · [Rust 客户端](../sdks/rust/README.md) · [存储架构](storage-architecture-rfc.zh-CN.md)

QVSP 让多个应用围绕少量公开事实达成一致。集合声明谁可以修改记录。签名交易指定版本、拟写入的数据和策略需要的证据。读者可以对照终局区块独立验证查询结果，无须信任提供数据的 HTTP 服务。

以用户名过户为例，原号主授权转出，新号主确认接收，应用方只需参与首次注册。账本检查双方凭证、记录序号和索引属性。客户端验证终局与记录证明，再核对展示名和 12 字节用户标识是否与记录键及属性一致。消息、文件和服务凭证留在链下。**写入的正文是公开数据**，即使当前记录已删除，历史规范交易仍可能包含原文。

## 从签名请求到独立查证

```mermaid
flowchart LR
    A["客户端签署请求"] --> B["验证发送者与声明的签名主体"]
    B --> C["检查版本并执行守卫"]
    C --> D["原子结算费用、押金和状态行"]
    D --> E["提交统一状态根"]
    E --> F["证明集合与记录双槽"]
    F --> G["验证终局、状态和业务正文"]
```

### 集合与引用

账户控制自己的 `self:<AccountId>` 命名空间，轮换凭证不改变该空间。系统前缀 `sys:` 保留给协议，Q3 开放两张 `sys:ra` 表，Q4 增加 `sys:ii-portal/releases`。创建时实例号与策略序号均填零。账本分配单调递增的非零实例号，初始策略序号为 1。后续交易必须同时匹配两者。同名集合重建后，旧引用失效。

`ApplyAppBlueprint` 一次创建 1–8 个集合及最多 16 条初始记录。目标指定第一张表。签名覆盖有序清单。草稿中的依赖节点用实例号零和缺省的显式所有者表示局部引用，此时策略序号字段存放从零开始的集合索引，签名中的集合名必须与该索引一致。内核在持久化前解析出真实实例号和策略版本。重名、初始键重复、引用错误、守卫未通过或押金不足都会回滚整笔交易。初始记录沿用普通写入或暂存规则，显式读取的依赖来自本笔交易前的状态。

命名空间所有者负责安装集合和删除空集合。当前实现只允许所有者修改由自己出资的空集合策略。`UpdateAppPolicy` 会递增策略序号。置换金库出资人不改变管理权、实例号或策略序号。

### 有界策略

[VerifyGuard](../crates/qtn-core/src/qvsp/guard.rs) 包含 1–32 个按拓扑顺序排列的节点。子节点必须位于当前节点之前，列表不得重复。每个节点都须能到达最终输出。执行器按块内交易顺序读取暂存状态和区块时间，每个节点只求值一次。写入、吊销或删除、否决分别配置策略。

| 谓词类别 | 约束 |
|---|---|
| `AllOf`、`AnyOf`、`ThresholdKOfN` | 门限按不同账户或不同裸公钥摘要计数，只接受同类的直接签名子节点。 |
| `AccountSigned`、`RawKeySigned` | 主体可固定，也可由当前、拟写入或依赖记录的属性指定。要求后量子签名时检查实际使用的凭证。 |
| `TargetExists`、`DepRecordActive`、`Not` | 物理存在包括过期记录与墓碑。只能对目标存在性或固定键、精确版本的依赖取反。缺少声明、错键、版本或模式不匹配均不能使否定条件成立。 |
| `CallerMatches`、`OwnsVerifiedIdentity` | 验证发送者或仍有效的身份绑定。每张图至多两次身份查询。 |
| `AttrCompare` | 比较强类型属性，顺序及位掩码运算只接受无符号整数。每条可成功的属性读取分支都须检查对应依赖是否活跃。 |
| `WallClockWindow`、`MaxRecordTtlMs`、`EnforceSchema` | 检查含首尾的 BFT 时间窗口、有效期、模式摘要和有序属性类型。最大 TTL 为零时只允许永久记录。 |

按槽位顺序声明至多四个不同的正式状态键和对应的集合引用。每张图中每个依赖槽至多一个绑定节点。只有正向依赖允许显式将守卫的预期策略序号设为零，以跟随同一实例的策略变化。签名中的读取引用仍须提供当前精确序号。缺省的正向分支求值为假。依赖记录不存在时须固定记录键，才能确定证明对应的槽位。

### 签名与重放

发送者使用已有 Passkey 交易签署完整请求。声明中包含读取键、至多八个协签账户和至多八个裸钥主体，两组签名主体分别严格升序。Q1–Q3 使用 ML-DSA-65 辅助签名。Q4 另支持绑定 RP 的 ES256 和混合断言。同块前序交易换钥后，后续交易按最新凭证检查。`QvspRequest::access_set` 描述从请求可直接确定的键。策略还可解析身份与证书键，押金结算会从被改动的记录中查出应退款的账户。

规范交易承诺正文、签名主体声明、扣款上限、版本条件等全部状态输入。临时签名材料和验签用裸公钥进入[分离见证](merkle-tree-blocks.zh-CN.md)。经终局认证的裁剪重放可以跳过这些验签操作，仍须重新执行守卫、账务和状态转移。

## 记录生命周期、费用与押金

`ImmutableOnce` 禁止覆盖已有正式槽。`MonotonicSeq` 核对当前序号，首次写入用零。`RevocableClaim` 预留存放墓碑的空间和押金。`TimelockStaged` 将候选与正式记录分开保存。候选 ID 为 `(height << 16) | accepted_ordinal`，并与记录键、基准序号、实例和策略绑定。同键已有候选时不能追加第二个。

| 操作 | 执行费（Gas） | 效果 |
|---|---:|---|
| `CreateAppCollection`、`ApplyAppBlueprint` | 每集合 5，另计初始写入 | 锁定描述符和指定的金库金额 |
| `PutAppRecord`、`StageAppRecord` | 2 + 向上取整的计费 KiB 数 + 声明依赖数 | 写入正式记录或暂存候选 |
| `ManageCollectionBond`、`ReplaceSponsor`、`UpdateAppPolicy` | 1 | 调整可用余额、置换出资人或修改空集合策略 |
| `ActivateStagedAppRecord` | 1 | 核对时间、ID 与基准，原子替换正式槽 |
| `RevokeAppRecord`、`VetoStagedAppRecord` | 0 | 吊销活跃声明或在激活前否决指定候选 |
| `DeleteOrSweepAppRecord`、`SweepStagedAppRecord`、`DeleteAppCollection` | 0 | 清理满足条件的记录，或删除空表且金库为零的集合 |

签名中的 `max_debit_gas` 限制执行费和发送者新增净锁定量之和。后续解锁不能支付本次交易费。失败交易不消耗 nonce、费用、序号或实例号。只有金库出资人可以追加或提取可用余额。置换时由命名空间所有者与新出资人共同授权，绑定原出资人及应承接的准确总额。新出资人从可转赠的铸造 Gas 中足额锁定，原出资人全额收回，计入接收 Gas。无需扫描或改写记录。

吊销清空正文、保留属性、释放超额押金。尚存的墓碑不可覆盖。最早清理时间取原到期时间与吊销后 30 天中的较晚者。普通过期行从到期后第一毫秒起可清理。前七天限出资人或获授权的管理员清理，此后任何人均可触发。退款只退给原付款人或金库。直接删除活跃的非吊销类记录需要显式守卫。存在同键候选时禁止删除正式记录。过期候选由单独的后台清扫交易按候选 ID 清理。

提案器先为 32 笔紧急交易预留空间，计入必要的 nonce 前序和见证字节，再填普通容量。空闲容量可回借，紧急项也可超过 32 笔。每块最多 32 笔后台维护由共识执行单独限制。证书吊销仍然预付且免费。以上调度不保证固定的入块延迟。

## 存储与对账

`APPC` 的值标签为 `0x15`，`APPR` 双槽共用 `0x16`。键前像先写所有者编码，再写大端 u16 长度和集合名。APPR 继续写槽号、大端 u16 长度和记录键。账户所有者编码为字节 1 加 16 字节账户 ID。系统所有者预留字节 2 加带长度前缀的机构名。名称匹配 `[a-z0-9][a-z0-9_-]{0,31}`，记录键长 1–128 字节。按统一状态域散列。记录携带自身键前像与实例号。含标签的完整值至多 4,096 字节。属性最多八项，合计编码至多 512 字节。

状态键表共有 20 个命名空间和 22 个值标签。`VK` 仍占用 `0x12`、`0x13`、`0x14`。集合外层只有 `1 = spec`。两种记录外层均按 1–6 编码所有者、集合名、槽号、记录键、下表中对应的载荷和实例号。槽号须与载荷和散列键一致。

| 载荷 | 规范映射键 |
|---|---|
| `AppCollectionSpec` | 1 版本，2 所有者，3 集合名，4 修改模式，5 押金模式，6 金库可用额，7 出资人，8 字节上限，9 写入守卫，10 吊销或删除守卫，11 否决守卫，12 可选派生读取守卫，13 描述符押金，14 已占槽数，18 实例号，19 策略序号，20 金库已分配额，21 固定组织模板摘要 |
| `AppStateRecord` | 1 模式摘要，2 序号，3 状态（`Active` 或 `Revoked`），4 时间，5 高度，6 入块序号，7 到期时间，8 属性，9 正文，10 押金，11 出资人，12 可吊销标志（假值省略） |
| `StagedRecordCandidate` | 1 候选 ID，2 基准序号，3 模式摘要，4 到期时间，5 属性，6 正文，7 最早可执行时间，8 提交人，9 押金，10 出资人，11 基准策略序号 |

为零的金库金额、押金及正式记录入块序号省略。金库出资的记录省略出资人。每个被占用的槽位均计数，包括已过期记录。时间以 BFT 毫秒表示。零到期时间表示永久有效，正数包含到期的最后一毫秒。过期记录不能满足依赖。

每个对象押金为 `ceil((B + 128) / 128)`，永久活跃记录和永久候选翻倍。B 包含值标签及去掉押金字段后规范编码的外层结构。描述符按最宽记录计数字段计费，候选还须覆盖激活后的最大尺寸。金库在可用余额与已分配余额间划转。独立记录向写入人收取押金。自付费和本户自锁均先扣接收 Gas，退款只进接收 Gas。锁定不计入消耗，存量压力只计算流通量。

恢复时先验证键前像、规范编码、实例、双槽计数、候选基准和每个金库的已分配金额，再发布状态。逐个核对出资人，并验证全网可用余额和锁定余额之和等于 Gas 总量。已验证的规范块在裁剪分离签名后仍保存全部执行输入，重放应复现相同的状态与区块头承诺。

## 独立验证

查询集合使用 `GET /chain/app/collection/{ns_owner}/{collection}/proof`，查询记录使用 `GET /chain/app/record/{ns_owner}/{collection}/{key_hex}/proof`。后者即使双槽都为空也返回三条路径。将预期链 ID、本地信任锚和自己构造的查询交给[便携验证器](../crates/qtn-core/src/qvsp/proof.rs)。应用还要按同步策略拒绝过旧的高度。

1. 认证共享终局头及时间戳。从预期命名空间、集合名和二进制记录键推导查询键。
2. 对同一已签名状态根检查每项包含或排除证明。缺少路径、前像错误、编码不规范、记录孤立、实例或候选基准不匹配均应拒绝。
3. 将已验证的集合实例和策略与应用持有的引用比较。按下表读取正式状态。正式记录可以同时带有独立候选。
4. 解码正文，检查模式、键、属性和业务约束。忽略未经验证的展示字段。

| 状态 | 锚定高度可验证的事实 |
|---|---|
| `AbsentAtHeight` | 两槽均有排除证明，不能推断过去是否存在。 |
| `StagedOnly` | 候选存在，正式槽有排除证明。 |
| `Active` | 正式记录活跃，永久有效或锚定时间未超过到期时间。 |
| `Expired` | 存储状态仍为活跃，但非零到期时间早于锚定时间。 |
| `Revoked` | 正式槽为墓碑，即使已过原到期时间也优先判为吊销。 |

### dMsg 示例

[Rust 示例](../sdks/rust/src/dmsg.rs) 用通用蓝图安装两个由金库出资的集合。永久 `handles` 记录使用小写 ASCII 键，保存号主账户和补齐的 Xid。首次注册由应用与号主签名。修改展示大小写和过户都需要原、新号主确认，两者相同时签署一次即可。该集合未配置直接删除守卫。

`devices` 的键由 12 字节 Xid 和 32 字节设备 ID 拼接。登记新设备须有应用、账户所有者签名和设备的 ML-DSA-65 裸钥持有证明。完整公钥保存在规范正文，设备见证可以裁剪。仅当前号主有权吊销设备。客户端按正文重新生成记录，核对键、号主、角色、权限、Xid 前缀和签名公钥 SHA-256 摘要。链上吊销不能收回已经交付的秘密。

## 条件密钥派生

应用可以把加密文档保存在链下，用公开记录授予访问权。例如，成员记录的属性 0 是账户，属性 1 是团队名 `team`。读取守卫用 `AllOf` 组合三项检查。`DepRecordActive` 要求记录仍然有效，`CallerMatches` 将申请人与属性 0 比对，`VetKdSubIdPrefixAttr` 将子身份首段与属性 1 比对。以 `/` 分隔时，该成员可申请 `team/report`，`teams/report` 和 `team` 都不匹配。撤销成员资格可以阻止后续依赖这项授权的释放。**已取得身份密钥的人仍能解开该身份下的密文。** 如需改变后续数据的访问范围，应更换身份并重新加密。

### 固定应用引用和主钥

1. 在蓝图中设置 `vetkd_read_guard`，或修改由所有者出资的空集合策略。未设置读取守卫时拒绝派生。`AppStateGuarded` 固定完整引用，规范串为 `chain:<chain_id>|app:self:<AccountId>:<slug>:<instance>:<policy>`。实例号和策略序号均为无前导零的十进制正整数。重建集合或修改策略会改变作用域，操作前须安排数据迁移。
2. 新加密须在同一终局状态根下核验 `Purpose::Identity` 注册主钥及指定它为活跃主钥的目录，并设置最低可接受高度。保存完整 `VetKdEnvelope`，包括格式、套件、链、主钥标识、作用域和子身份。轮换后仍按原主钥提取。`ExtractOnly` 只在截止高度之前接受提取，`Retired` 不接受新订单。应在截止前完成重封装并验证可恢复性。
3. 签署 `DeriveVetKdByKey`，携带原主钥、个人传输密钥对的 `Inline` 公钥和按槽位顺序排列的至多四个不同的正式 APPR 状态键。传输私钥留在本地。使用 Simplex 签名交易入口。该作用域不支持单机网关同步 JWS 提取、已注册传输键引用和公开传输模式。目录缺失时不会自动选择创世主钥。

[Rust 客户端](../sdks/rust/README.md) 提供 `seal_app` 和 `app_order`。[线格式](api-reference.md#qvsp) 列出签名输入。使用 CLI 时，先用 `vetkd verify-key --app-use encrypt` 核验主钥，同时保存 `--out` 和 `--record-out` 两份文件，再交给 `vetkd encrypt --envelope --scope-app self:<AccountId>:<slug>:<instance>:<policy>`。提取时用 `--app-use extract` 核验原主钥，向 `vetkd request-key` 提供 `--app-envelope`，按需附加 `--app-read-deps`。

### 读取守卫如何求值

[共用求值器](../crates/qtn-core/src/qvsp/derivation.rs) 读取原申请人、子身份、BFT 时间和经过验证的状态。每个读取守卫最多 32 个节点、两次身份查询。每个已声明槽位须固定集合、实例和策略。每条读取属性或键片段的成功分支都须确认对应正式记录活跃。读取守卫禁用账户签名、裸密钥签名、签名门限、写入目标、TTL 和写入模式约束。`CallerMatches` 比对申请人和指定主体。`OwnsVerifiedIdentity` 还会检查对应的身份登记和证书。

`VetKdSubIdPrefixKey` 比较子身份首段与可打印 ASCII 记录键的首段。属性版本与完整的 `ShortAscii` 值比较。分隔符从 `._:/@+-` 中选取一个字节，分隔后的两部分均须非空。固定键的排除证明可以证实记录不存在，缺少证明则拒绝。

### 付费订单如何完成

| 阶段 | 所需证据 |
|---|---|
| 释放 | 入队和每次尝试都按块内顺序检查状态。签名节点在批准、采样和生成份额时检查最新已认证区块头。订单、主钥、集合描述符、记录、身份和证书须在同一状态根下通过验证。入队后发生的撤权、过期或版本变更仍可阻止释放。 |
| 收据 | 签名节点返回份额前先持久化会话绑定和私有争议输入。`Witness` 核对当前订单以及本机持久化的决定、纪元、会话、槽位、输出和开启路径，重启后重新加载绑定。删表不能推翻已绑定的输出。结算仍需达到门限并取得终局收据。 |
| 争议 | `ProveRetainedDelivery` 和 `ProveRetainedDeliveryAuto` 使用 `NS_THRESHOLD_HISTORY` 的交付与派生锚点、原始输入、成员表和保留证据，无需恢复已删除的应用表。待处理订单的 `ProveDisputedDerivation` 不能替代历史锚点。 |

私有订单预付 50 Gas，成功时全额结算。到期未完成时，取入队底费（通常为 5 Gas）和每次已授权尝试 10 Gas 的累计费用中较大者，余款退给实际付款人。单个节点写入 WAL 不会触发全额结算。重试使用新会话。挑战退款另按裁决规则处理。节点须保留证据至最后合法响应期结束，覆盖 1,800 块挑战期及 300 块响应期。底层交付机制见[门限协议](threshold-protocol-21.zh-CN.md)和 [PQ-vetKD](pq-vetkd.zh-CN.md)。

## 组织认证与证书签发

Q3 是显式启用的 Simplex 测试配置。登记机构（RA）在链下核验组织资料，与企业联署一条有期限的公开声明。每次申请证书仍要核验订阅者、域名授权和当前资质。卷宗和传输私钥保存在链下，声明只存拟公开的字段和完整加密信封的 SHA3-256 摘要。

### 创世名录和固定模板

在高度零的未封存快照中，先安排 Q0–Q2，再调用 `snapshot.schedule_qvsp_q3(height, sponsor, revokers, &authorities, &auditors)?`。`height` 不早于 Q2。签署创世快照前，出资账户须已有足够 Gas，五名不同的撤销人、RA 运营账户和审计员须锁定后量子凭证。初始化一次性从出资人余额锁定两个描述符及全部记录的押金。没有默认 RA 或动态准入。

| 创世集合 | 固定引用 | 授权规则 |
|---|---|---|
| `sys:ra/accreditations` | 实例 1，策略 1 | 以 RA slug 为键，绑定运营账户、档位掩码、全球标志、获批国家列表和审计材料摘要。限定辖区时，组织所在国及注册国都要获批。 |
| `sys:ra/audit-access` | 实例 2，策略 1 | 键为 `<ra_slug>:<auditor>`。审计员只能经具名身份主钥提取 `<ra_slug>/<dossier_id>`，作用域为 `chain:<chain_id>|app:sys:ra:audit-access:2:1`。 |

普通交易只能由五名预置撤销人中的三名共同授权，免费吊销指定的系统记录。两张系统表独立撤销。吊销发证资质不会删除历史卷宗或撤掉审计员的独立权限。

RA 在自己的命名空间用 `CreateAppCollection` 选择 `OrgTemplate`，建立空的 `org-claims` 集合。内核固定 `RevocableClaim`、`CollectionVault`、准入引用、写入与撤销守卫及模板摘要。普通同名集合、蓝图及策略更新均不能取得该标识。替换模板须在记录与墓碑清理、金库余额清空后新建实例并重新联署。

写入要求 RA 的 ML-DSA-65 签名和不同企业账户的同意。读取槽 0 固定本 RA 的准入记录。声明属性依次为企业账户、单比特档位、两字节大写国家代码、卷宗摘要。正文是规范 CBOR 编码的 `VerifiedOrgSubjectDn`，有效期最多 397 天。RA 或企业任一方均可免费撤销。已签发证书仍须单独通过 `RevokeCert` 和 CRL 撤销。

### 从声明到门限签名

1. 用[命令行工具](../crates/qtn-cli/README.md)在两台机器上分别准备和联署声明。待终局后，同步获取准入记录和组织声明的公开证明。核对链 ID、信任锚、最低高度和同一区块头。签署请求时固定 RA、两个集合的完整引用、记录键、声明序号、档位和记录摘要。最后一项防止清扫后同键同序号的新记录接替旧声明。
2. `organization_request_from_csr` 验证 PKCS#10 持钥证明，提取公钥和 SAN，并检查 CN。组织字段仅取自已核验声明。普通域名和 URI 中的 DNS 权威名称分别需要独立的 dACME 法定人数及有效的 CAA 观察。无 DNS 的代码签名和 Agent 请求须绑定受益人自己的 `qtn://` URI 或与声明完全一致的 `urn:lei:` URI。CN 留空时使用首个规范 SAN。
3. 账本入队时读取同一块内的最新状态。签名节点在最新认证状态根下验证三条包含证明，分别对应准入 APPR、固定模板 APPC、声明 APPR。系统集合的实例与策略由签署的创世配置固定。节点重新核对档位、授权、费用和登记项，独立重建 TBS。缺少证明、混根、错版、过期或撤销均不能放行。待签期间丧失授权的订单按原付款人退款。

| 档位位值 | 测试配置名 | 用途与约束 |
|---|---|---|
| 1 | `ov-tls-7d`、`ov-tls-45d`、`ov-tls-90d` | 服务端 TLS。链上也支持带 DNS 的 OV 双向 TLS。 |
| 2 | `ev-tls-7d`、`ev-tls-45d` | 仅 `serverAuth`。必填注册号、企业类别和注册国。 |
| 4 | `ov-code-signing` | 90 天，仅 `codeSigning`。 |
| 8 | `vlei-agent-mtls` | 45 天双向 TLS。链上也支持客户端 TLS。创世名录须显式授予此位并配置 `GLEIF-QVI-2.0`。LEI 必填。 |

7 天和 45 天预付 80 Gas，90 天预付 120 Gas。`notBefore` 回拨 300 秒。`notAfter` 取 `notBefore + 天数 × 86400 − 1` 和声明到期毫秒整除 1000 后的较小值。从签发秒起不足一小时则拒绝。截断不改变档位价格。

测试配置通过签名交易 `POST /chain/tx` 使用。单机 ACME 直接签发入口不公布这些配置，收到组织请求返回 409。公网 Track A MTC 流程保持独立。测试策略 OID 和 LEI 校验只用于隔离环境的互操作检查，不代表公网信任、机构认证或外部审计。

## PQ-II 设备登录与恢复

Q4 只在显式启用的测试链上运行。它依赖 Q2，可与 Q3 名录共存。高度零的创世状态封存前，完成其他阶段的配置，再调用 `snapshot.schedule_qvsp_q4(first, sponsor, publishers, "https://id.example.test")?`。配置五个不同的 PQ 锁定账户。出资人从已有 Gas 中锁定集合描述符押金和 128 Gas 的发布池。客户端须从门户以外的可信渠道获取创世配置与足够新的共识信任锚。

### 验证设备

[断言验证器](../crates/qtn-core/src/qvsp/webauthn.rs) 采用受限的 [WebAuthn 断言流程](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion)。创世固定规范 HTTPS 来源及其精确 DNS 主机名的 SHA-256，后者作为 RP ID。非默认端口参与来源匹配。暂不接受原生应用来源、关联来源、跨源嵌入和额外认证器扩展数据。交易挑战区分签名角色，配合账户 nonce 防止重用。断言须同时满足用户在场和用户验证。仅凭 UV 标记无法证明用户使用了生物识别。

- 未绑定 RP 的旧 ES256 和 ML-DSA-65 继续使用原 COSE 签名。已绑定 RP 的 ES256 必须提交断言。已锁定的账户拒绝单独的经典算法。
- 私有算法 `-65570` 的公钥依次拼接 33 字节压缩 P-256 公钥、1,952 字节 ML-DSA-65 公钥和 32 字节 RP 摘要。注册、增添、恢复和使用时均要求两份签名。同一账户内各凭证的子公钥不得重复。混合凭证可以作为最后一把 PQ 凭证。标准 ACME 不接受这些设备断言。
- 仍有旧设备时，可由旧设备授权添加新凭证。漫游认证器必须能完成完整策略。缺少 PRF 等必要能力时，须选择其他已登记设备或明确发起恢复。

### 所有设备遗失

| 签名交易 | Gas | 生效规则 |
| --- | ---: | --- |
| `SetGuardianRecovery` | 1 | 选择另一已登记账户、固定一项策略，或清空两者。Q4 下重新配置会清除候选和冻结期并递增密钥纪元。 |
| `StageAccountRecovery` | 2 | 守护人或策略签名人提交 1–4 把完整替换凭证和持有证明。同时只能有一个申请，从区块时间起公示 48 小时。 |
| `VetoAccountRecovery` | 0 | 生效前号主可否决指定申请。新申请冻结七天，号主可重新配置解除冻结。 |
| `ExecuteAccountRecovery` | 1 | 到期后任一有足够 Gas 的账户可结算指定申请。复核目标纪元、守护人、策略及 PQ 锁后，整体替换凭证并递增纪元。 |

[策略引用](../crates/qtn-core/src/qvsp/recovery.rs) 固定号主的 APPC 键、实例号与策略序号。恢复时从写入守卫中只接受固定账户、固定裸钥摘要及其正向签名组合。目标账户不能计入守护人。禁止依赖交易发送者身份的通用谓词及依赖记录的条件。更换策略或重建集合后须重新绑定。增删凭证会使待执行申请失效。同块后续交易按新状态查找主签与协签凭证，裁剪重放也遵循相同顺序。

### 建库、报价和首次同步

使用 `MonotonicSeq`、`RecordCreatorPayer` 和号主守卫创建 `self:<owner>/pq-ii-vault`，按已终局证明固定实例号。[Rust SDK](../sdks/rust/src/pqii/vault.rs) 将主种子、盲化盐、主体秘密各 32 字节组成 96 字节根载荷。Level 2 为每站独立生成随机的 32 字节种子，锚点键为 `site:g<generation>:<blind-tag-hex>`。根载荷不含站点列表，须另存站点配置、persona 和站点纪元。

1. 从经认证目录选择 Active 身份主钥，以 `AccountPrivate { owner }` 封装。根载荷使用 `pq-ii/vault-v1/g<generation>`，独立站点使用 `pq-ii/site/g<generation>/<blind-tag-hex>`。保留原始头部和完整规范信封的 SHA3-256。
2. 模式 0 将信封保存在链下，可给出最多两条各 128 个 UTF-8 字节的提示。另备独立副本。模式 1 只用于根密文，先写 16 条各 2,543 字节的分片，再发布 `manifest`。每个分片键固定代号、完整摘要和从零开始的序号，刷新时保留旧分片。读取要求每片记录序号为 1、实例一致、终局区块相同。
3. 新设备验证正式记录与完整摘要后，用原主钥和新生成的内联传输公钥签署 `DeriveVetKdByKey`。遵守 ExtractOnly 截止与退役状态。本地解封后用设备 PRF 重新封装。每个独立站点需另行提取。迁移主钥时先用新的 Active 主钥重封并验证副本，再切换锚点。旧 K0 密文须显式使用旧格式读取和迁移，禁止从摘要猜测主钥。
4. 向 `Vault::quote` 传入预期实例、高度、时间和实际记录。清单计费投影不超过 1 KiB 时需 `8 + D(APPC) + D(APPR)`。估价复用执行逻辑。整数编码长度变化可能影响报价，签署前应核对扣款上限。注册另需 1 Gas，成功普通提取每次 50 Gas。可燃烧 QTN 或接受他人明确转账。默认无欢迎赠送。

跨端派生统一使用 UTF-8 文本、大端定宽整数、原始 16 字节账户 ID 和小写十六进制盲化标签。HKDF 参数依次为输入材料、盐、上下文和输出长度。以相应的 32 字节结果作为 ML-DSA-65 确定性密钥生成的输入。

```text
P = origin || "|" || u32be(persona)
S = P || "|" || u64be(site_epoch)
blind = HMAC-SHA256(blind_salt, "QTN-PQII-BLIND-V1|" || S)
sub = base64url_no_pad(HMAC-SHA256(subject_secret, "QTN-PQII-SUB-V2|" || P))
salt1 = "QTN-PQII-L1-SALT-V1|" || chain || "|" || account[16] || u64be(generation)
seed1 = HKDF-SHA512(master_seed, salt1, "QTN-PQII-SITE-L1-V1|" || S, 32)
salt2 = "QTN-PQII-L2-SALT-V1|" || chain
seed2 = HKDF-SHA512(independent_site_seed, salt2, "QTN-PQII-SITE-L2-V1|" || origin, 32)
```

### 验证门户和站点

使用[双槽证明](#独立验证)读取 `sys:ii-portal/releases/current`。单独启用时固定实例 1，与 Q3 共存时为实例 3，策略序号均为 1。三人联署按路径排序的资产清单。24 小时内任一发布人可以否决。到期后须另行激活。`Q4Schedule::verify_release` 核对已固定信任锚的正式 Active 记录、最低高度与发行序号、全部路径及各资源 SHA-256。候选不会自行覆盖正式版本。首装与验证器更新仍依赖可信分发渠道。

[站点验证器](../sdks/rust/src/pqii/delegation.rs) 核验签名中的来源、链、主体、代号、独立会话公钥和五分钟内一次性挑战。委托最长八小时。保留主体秘密可跨代保持 `sub`。换绑要求旧钥签发的关联声明或预先登记的独立复核。重置主体秘密会改变主体。清单证明无法单独证明站点归属。若站点另行实施账户关联恢复，须核实原有绑定、明确同意和新授权。披露 AccountId 可能让站点相互关联。既有令牌由站点负责处理。

[浏览器登录](../sdks/ts/README.md) 默认采用整页[授权码流程](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest)和 [S256 PKCE](https://www.rfc-editor.org/rfc/rfc7636)。业务站点后端保管 state、nonce 和 verifier，精确匹配完整回调，交换一次性授权码并检查已验签令牌的发行方与受众。弹窗可选。[COOP](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Opener-Policy#opening_with_window.open) 可能切断 opener。只有来源、窗口和 state 均匹配时才接收消息。无法通信时回到整页流程，保留现有隔离头。

运行 `qtn-cli pq-ii vectors` 对照[公开向量](../sdks/pqii-vectors.json)。Rust、UniFFI 和浏览器 Worker 核对两种 ML-DSA 公钥摘要。[Swift](../sdks/swift/README.md) 独立核对盲化标签、主体和两种 HKDF 输出。JS 只能尽力清理缓冲区。实际部署 Worker 和 OIDC 组件仍须依托可信应用代码和独立的用户认证。

## 启用与兼容

五个阶段均默认关闭。在隔离链确认创世承诺前配置初始 `ChainLedgerSnapshot`。所有副本都须对激活高度达成一致。单机网关的初始高度可能已包含 Root 和 ICA 的证书登记高度。以下示例在初始高度之后的第一个区块开启 Q0–Q2。Q3 还需按上文配置测试名录。

```rust
let first = snapshot.height.checked_add(1).ok_or("height overflow")?;
snapshot.schedule_qvsp(first)?;
snapshot.schedule_qvsp_q1(first)?;
snapshot.schedule_qvsp_q2(first, false)?;
```

Q0 开启所有者模式，Q1 增加策略、蓝图、过户和生命周期，Q2 开启条件派生。每个阶段都可在前一阶段的激活高度或更晚开启，也可省略尚不需要的后续阶段。第二个参数为 `false` 时，应用订单只接受注册主钥。显式设置 `true` 且创世主钥的 `VetKdPolicy` 已激活时才允许 K0 兼容订单。创世后不能修改激活计划。Track A 签发、质押、分红和委员会选择仍独立于应用表。

旧账本快照缺少扩展时，存储锁定量为零，原有 Gas 全部流通，应用表为空。零账户锁定量、缺省计划、空行列表和缺省辅助签名均省略编码。既有交易判别字与零锁定账户摘要不变。开发网关对外层文件严格检查存储版本，验证新格式时应使用全新的独立数据目录。保留原目录配套的密钥、WAL 与快照。已有网络没有自动原地迁移路径。

## 互操作向量

链 ID 为 `q0`，发送者为大端整数 `2^64` 对应的 16 字节，凭证 `k`，nonce 为 1。创建集合 `a`，使用 `MonotonicSeq` 和 `RecordCreatorPayer`，初始池、依赖和协签均为空，授权上限为 8 Gas。规范请求为 104 字节，交易 ID 为 `8e55a116789b68bd65885f08ddfe606545178f4bd3e56e057270b925827f38e7`。集合行占 159 字节，押金投影为 165 字节，执行费 5 Gas，押金 3 Gas。完整字节和旧交易对照见[测试向量](../crates/qtn-core/src/tests/qvsp.rs)。

再用同一发送者、凭证和 nonce，在链 `q2` 上分别请求 `AccountPrivate` 和 `chain:q2|app:self:AAAAAAAAAAEAAAAAAAAAAA:docs:2:1`。子身份为 `team/doc`。仅用于编码测试的传输公钥以 32 个 `cd` 字节为种子，后接 84,480 个零字节。具名主钥 ID 为 32 个 `55` 字节。应用订单唯一的依赖键为 32 个 `44` 字节，旧作用域不带依赖。可用下列交易 ID 检查两种签名编码。

| 作用域 | 入口 | 交易 ID |
|---|---|---|
| `AccountPrivate` | K0 | `7a8e0db70d9e6be9d10a9ea554f748e254fe75f9d6b3e1a73abfd06b6a7c84a4` |
| `AccountPrivate` | `ByKey` | `1629819ff9ee4dfc7618aa1ba5096279e10f60b53bfb7264bc416166f3c8a350` |
| `AppStateGuarded` | K0 | `78d437bb1f26aa58e9466e658a4a20eb30821ed505d34a601f3c0d0292d6547b` |
| `AppStateGuarded` | `ByKey` | `332edd77845e8c5c33ea6e4a89e0863a888e11402a0dd13e8d54e46ae9e6894d` |

上述向量的规范交易条目（不含分离见证）在 K0 下由 84,628 B 增至 84,687 B，在具名主钥下由 84,678 B 增至 84,737 B。这个例子中应用引用和一个依赖合计增加 59 B。内联传输公钥仍占主要空间，容量评估要同时考虑交易字节和各主钥可用的尝试次数。

## 本地测量

下表列出[创世主钥测试](../crates/qtn-core/src/tests/qvsp.rs)和[具名主钥测试](../crates/qtn-core/tests/bft_clock_and_beacon.rs)中的私有订单。申请数包括入队前被拒绝的交易。各场景最多积压一笔订单。具名主钥的两行从同一授权快照分支，分别验证成功与中断，不能相加估算吞吐量。

| 主钥与场景 | 申请 | 入队 | 完成交付 | 退款笔数 | 退回 Gas |
|---|---:|---:|---:|---:|---:|
| K0 自付，撤权后到期 | 8 | 1 | 0 | 1 | 45 |
| K0 代付，未授权到期 | 2 | 1 | 0 | 1 | 45 |
| 具名身份主钥，删表后交付 | 1 | 1 | 1 | 0 | 0 |
| 具名身份主钥，一次授权后中断 | 1 | 1 | 0 | 1 | 40 |

在 Apple M1 Pro、16 GiB 内存的主机上，用测试配置和两个 Rayon 工作线程执行一次[隔离网关演练](../sdks/rust/tests/dmsg.rs)。单个进程包含客户端、网关和模拟副本。手动连续出块，从开户后的锚点开始共 11 块，锚定时间跨度 4,410 毫秒，没有固定出块间隔。进程最大驻留内存为 76.8 MiB（macOS `/usr/bin/time -l`）。这是一次小样本功能测量，不能据此推算生产吞吐量。

每行取一份单机证明，表中 B 表示字节。三条路径包含值或排除证据，CBOR 和 JSON 为各自的完整响应体，含共享终局材料，不含 HTTP 头。用时覆盖两次本地 HTTP 读取、解码比对与一次离线验证。

| 场景 | 集合路径 B | 正式路径 B | 暂存路径 B | CBOR B | JSON B | 用时 ms |
|---|---:|---:|---:|---:|---:|---:|
| 未注册用户名 | 630 | 2481 | 456 | 74144 | 148309 | 5.79 |
| 活跃设备 | 718 | 4004 | 2552 | 77867 | 155755 | 5.97 |
| 吊销设备 | 717 | 544 | 2552 | 74402 | 148825 | 6.19 |
| 仅有候选 | 419 | 896 | 349 | 72258 | 144537 | 6.57 |
| 正式记录和候选并存 | 419 | 409 | 303 | 71721 | 143463 | 6.27 |

设备记录完整值为 3,757 B，吊销后墓碑为 297 B。用户名注册、过户、设备登记、吊销各提交一次成功样本，耗时依次为 165.2、169.3、185.4、175.1 毫秒。11 块裁剪重放用时 3.35 ms，从已导出的状态键值重建用时 3.87 ms。重建计时不含数据库打开与磁盘读取。

### PQ-II 样例

[SDK 测试](../sdks/rust/tests/pqii.rs) 不预设补贴。模式 0 使用两条各一字节的提示、实例 2、代号 7 和链 `qtn-test`。APPC 与清单 APPR 各占 169 和 357 字节。计费投影分别为 175 和 355 字节，锁定 3 和 8 Gas，加上执行费 8 Gas，已有账户合计需要 **19 Gas**。

模式 1 使用两条各 128 字节的提示，执行需 88 Gas，锁定 751 Gas。开户并提取一次后合计 890 Gas。增加 100 个独立站点锚点，计入 101 次提取、不计开户时共需 7,589 Gas。最大带标签记录为 2,782 字节。以上仅为样例，每次发布前应重新报价。

本地 HTTPS 测试中，Chromium、Firefox 和 WebKit 各完成九次整页登录和九次请求弹窗的登录。门户为 `unsafe-none`、业务页为 `unsafe-none` 或 `same-origin-allow-popups` 时能收到消息。每款浏览器的其余七种组合均回退到整页。测试使用本地令牌和合成 PRF 输入，未覆盖实体认证器或手机浏览器。

## 限制资源占用的验证方式

逐条串行执行。存储测试使用小委员会和进程内的确定性测试运行时。

```bash
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo check --locked --workspace --all-targets
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p qtn-core --lib --test bft_clock_and_beacon -E 'test(qvsp) | test(multi_master_directory_lifecycle)'
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p qtn-cli qvsp
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p qtn-node --lib -E 'test(qvsp) | test(validator_rpc_serves_verifiable_state_and_mmb_proofs)'
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p qtn-qvsp-client --test dmsg --success-output=immediate
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p qtn-qvsp-client --features mobile --lib --test pqii --test-threads=1 -E 'test(qvsp_q4)'
QTN_Q3_CERT_DIR="$(mktemp -d)"
export QTN_Q3_CERT_DIR
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run --locked -p qtn-core --lib qvsp_q3_signed_orders
python3 -B scripts/verify_openssl.py --qvsp-dir "$QTN_Q3_CERT_DIR"
```

外部检查使用测试密钥为真实排队订单的 TBS 签名，检查证书链、DER 字符串类型、SAN、EKU、策略 OID、LEI 和有效期。它不启动生产签名委员会。
