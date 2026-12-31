# Rootance 用户与开发者指南

**[English](user-guide.md) | [简体中文](user-guide.zh-CN.md)** · [白皮书](whitepaper.zh-CN.md) · [协议与密码学蓝图](blueprint.zh-CN.md) · [门限 ML-DSA](threshold-mldsa65.zh-CN.md) · [PQ-TKD](pq-tkd.zh-CN.md) · [MTC 证书](merkle-tree-certificates.zh-CN.md) · [治理与权责规范](governance-and-roles.zh-CN.md) · [AccountId 规范](account-id-design.zh-CN.md) · [API 参考](api-reference.md)

> **开发原型与安全边界提示**
> 本仓库同时提供**单机持久化 ACME 联调模拟器**（`rta-core --serve --dev-single-host-direct-sign --dev`）与**多进程 Commonware BFT 及门限节点栈**（`rta-validator`、`rta-signer`、`rta-gateway`），配套零外部运行时依赖的 `rta-cli` 工具，完整覆盖统一 16 字节 `AccountId`、ACME v2（`ML-DSA-65` + `ES256`）、双轨 IETF PLANTS 默克尔树证书（`MTC`）、Track B `PQ-ICCSA` / `mTLS`、Module-MP12 真正离线 `PQ-TKD` 以及轻客户端状态证明。
> **当前处于未经外部审计的开发原型阶段，严禁用于生产 TLS 信任锚或托管真实资金。** 在单机模拟器模式下，所有开发密钥由 `genesis_seed` 确定性派生；内部协议/存储/密钥库格式号在开发阶段会持续迭代，并将在公开测试网启动时统一重置为 `1`。详见 [§7.3 三级成熟度分层与主网路线图](#73-三级成熟度分层与主网路线图)。

---

## 目录

1. [5 分钟快速开始](#1-5-分钟快速开始)
2. [核心概念与安全模型](#2-核心概念与安全模型)
3. [节点启动与 HTTPS 反向代理部署](#3-节点启动与-https-反向代理部署)
4. [ACME v2 证书自动化指南](#4-acme-v2-证书自动化指南)
5. [Track B 开发者实战（Agent 身份、mTLS、MTC、PQ-TKD、轻客户端）](#5-track-b-开发者实战agent-身份mtlsmtcpq-tkd轻客户端)
6. [`rta-cli` 命令行与 Passkey 账户手册](#6-rta-cli-命令行与-passkey-账户手册)
7. [持久化存储、监控运维与原型边界](#7-持久化存储监控运维与原型边界)
8. [进阶治理、组织凭证与多机运维工作流](#8-进阶治理组织凭证与多机运维工作流)

---

## 1. 5 分钟快速开始

### 1.1 环境要求

- **Rust 工具链**：标准 `rustc` / `cargo`（Rust 2021 edition）
- 本地演示需安装 `curl` 和 Python 3。
- **Python 外部验证（可选）**：Python 3.10+ 与 `cryptography>=50.0`（内含支持 `ML-DSA-65` 的 **OpenSSL 4.1+**）

### 1.2 编译构建与轻量验证（16 GB 内存安全护栏）

> **开发机内存提示**：请始终串行执行 `cargo` 命令（`CARGO_BUILD_JOBS=2`），切勿在 16 GB 内存开发机上直接运行无过滤的 `cargo test --workspace`；全量多进程重负载压测仅供大内存 CI 服务器执行，本地开发请使用 `scripts/accept_threshold_light.py` 或按单测名称过滤并加 `-- --test-threads=1`。

```bash
git clone https://github.com/Rootance/rootance.git
cd rootance

# 1. 快速工作区编译检查并构建全部 5 个可执行程序
export CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2
cargo check --locked --workspace --all-targets
cargo build --locked --profile ci --workspace --bins

# 2. （可选）运行可复现格密码/STARK 安全参数核算与门限轻量验收
python3 -B scripts/verify_lattice_security.py
python3 -B scripts/accept_threshold_light.py

# 3. （可选）导出示例证书与 MTC 产物至 certs_out/，并用独立 OpenSSL 4.1+ 及 16 阶段 ACME E2E 验证
./target/ci/rta-core
pip install "cryptography>=50.0"
python3 -B scripts/verify_openssl.py
RTA_PROFILE=ci python3 -B scripts/e2e_acme_client.py
```

编译完成后将产出 5 个独立可执行文件：
- `./target/ci/rta-core` — 单机 PoS-BFT 模拟器、ACME v2 / C2SP MTC 网关、Chain RPC 与本地隔离副本集群
- `./target/ci/rta-validator` — 多主机 Commonware `simplex` L1 BFT 验证者节点（搭载四支柱 `StorageEngine`）
- `./target/ci/rta-signer` — 独立隔离 L2 门限 `ML-DSA` 与 `PQ-TKD` 签名节点（`--init-vault`、`--ceremony`、`--endorse-genesis`、`--worker`、`--driver`、`--replenish-tkd`、`--inspect-vault`、`--register-l2` 及 HTTP 状态守护进程模式，通过 `--passphrase-file` / `--passphrase-stdin` 解锁）。升级时需重新配置旧开发版密钥库和状态快照，切勿将旧 WAL 搬到新密钥库。
- `./target/ci/rta-gateway` — 无状态水平扩展 HTTP / RPC / C2SP 静态瓦片边缘代理
- `./target/ci/rta-cli` — 零外部运行时依赖的用户与开发者命令行工具（严格零 `commonware-*` 依赖）

### 1.3 体验一个持久化本地测试网

在终端 1 启动**仅监听本机**的持久化开发网节点（`--dev` 会开启本机回环 HTTP-01、本地测试账户初始化与公开的测试网 EAB 密钥；严禁在公网可达节点开启）：

```bash
./target/ci/rta-core --serve --dev-single-host-direct-sign --dev \
  --bind 127.0.0.1:18880 \
  --http01-port 18881 \
  --data-dir ./my-rta-devnet
```

在终端 2 进入同一仓库根目录，使用 `rta-cli` 生成后量子密钥、注册开启 `pq_lock` 的账户、为文件加盖可信时间戳并离线核验轻客户端证明：

```bash
# 保存本地共识公钥摘要，供离线固定信任锚校验
curl -fsS http://127.0.0.1:18880/chain/status -o ./devnet.json

# 生成 FIPS 204 ML-DSA-65（COSE -49，RFC 9964）Passkey 密钥
./target/ci/rta-cli keygen --alg mldsa65 --out ./alice.json

# 在本地开发网注册账户（默认注入 100 RTA 流通余额 + 20 RTA L1 自质押），并自引导销毁 RTA 铸造 200 Gas
./target/ci/rta-cli faucet --key ./alice.json --pq-lock
./target/ci/rta-cli tx burn-gas --key ./alice.json --gas 200

# 为 README.md 锚定后量子可信时间戳并离线核验
./target/ci/rta-cli beacon tsa --key ./alice.json --file README.md > ./token.json
./target/ci/rta-cli verify timestamp-token --file README.md --token ./token.json --trusted-pk ./devnet.json

# 查看账户余额（含待领取质押奖励）、pq_lock 状态与当前终局区块高度，然后提取质押奖励
./target/ci/rta-cli account --key ./alice.json
./target/ci/rta-cli status
./target/ci/rta-cli tx claim-rewards --key ./alice.json

# 作为轻客户端独立验证账户状态：账户叶子 -> 默克尔路径 -> 状态根 -> BFT 终局签名
ALICE_ID=$(python3 -B -c 'import json; print(json.load(open("alice.json"))["account_id"])')
./target/ci/rta-cli verify account-proof --id="$ALICE_ID" --trusted-pk ./devnet.json
```

按 `Ctrl+C` 停止节点后，**使用同一 `--data-dir ./my-rta-devnet` 重启**：根 CA、已注册账户、`pq_lock` 状态、物理墙钟槽时钟、已签发证书、双层 CRL、MTC 窗口编号、待结算系统操作日志以及每个副本的 WAL 防重放墓碑均完整恢复。

关于原生分源质押、G1/G2/G3 治理仪式、组织（`OV`/`EV`）测试证书及多机 `PQ-TKD` 订单工作流，请跳转至 [§8 进阶治理、组织凭证与多机运维工作流](#8-进阶治理组织凭证与多机运维工作流)。

---

## 2. 核心概念与安全模型

### 2.1 双根并行架构

| 轨道                              | 适用场景                                                                                               | 典型 Profile                                                                  |      是否依赖浏览器根库       |
| :-------------------------------- | :----------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------- | :---------------------------: |
| **Track A（公共 WebPKI 合规根）** | 面向公共浏览器的网站 HTTPS（对齐 Chrome 2027 CQRP 与 CA/B BR）                                         | `tls-server`（90 天，纯 `serverAuth`）、`shortlived`（7 天，纯 `serverAuth`） |    是（主网需 CCADB 审批）    |
| **Track B（原生主权根）**         | **立即可用**：AI Agent 身份（`PQ-ICCSA`）、微服务零信任 mTLS（SPIFFE）、`dMsg` 加密通信、IoT、Web3 RPC | `tls-client`（纯 `clientAuth`）、`mtls`（双 EKU + `uri` SAN）、`PQ-ICCSA`     | 否（通过 MTC / SDK 离线验证） |

### 2.2 单调墙钟共识、`RTA` / 单跳 `Gas` 经济与 `0-Gas` 优先吊销

- **区块高度与物理墙钟槽解耦**：Simplex 区块高度按 `1, 2, 3, ...` 连续递增，而已终局 BFT 时间戳（`timestamp_unix_ms`）决定 2 秒物理墙钟槽。空闲时段可跳过墙钟槽，突发流量也可在同一墙钟槽内确认多个区块，不会虚增槽位排放或缩短协议安全冷却窗口（L1 验证者 `14 天` / L2 门限签名节点 `28 天`）及 `StrongBeacon` 收集窗口。
- **`RTA` 与对称单跳 `Gas`（`100%` 永久销毁、防软锁死）**：`1 RTA = 1,000,000 uRTA` 用于 PoS 分源质押、可归因 STARK 罚没担保与「双工作池 + 三水位储备池」（`35 / <=40 / <=15 / <=5 / <=5` 铸造即封顶）奖励结算。账户通过 `tx burn-gas`（`BurnRtaForGas`）按当前生效的 `>= 66.67%` 活跃 L1 质押法定人数汇率 `gas_price_urta`（每 4 小时限幅 `±12.5%`）将 `RTA` **`100%` 永久销毁**铸入 `minted_gas`（仅可通过 `tx transfer-gas` 单跳转出 1 次至接收方 `received_gas`；消费时**优先扣减 `received_gas`**，禁止二次转出或反向赎回）。`0 Gas` 持币账户调用 `tx burn-gas` 时自动内联多铸并消耗 `1 Gas` 交易费，永不软锁死。核心成本：轻量状态与 `PQ TSA` 时间戳 = **`1 Gas`**；7 天短期 MTC = **`2 Gas`**；标准 MTC / `PQ-ICCSA` = **`5 Gas`**；**证书与身份吊销 = `0 Gas`（签发预付）**；`PQ-TKD` 身份密钥提取 = **`50 Gas`**（离线加解密 `0 Gas`）；门限 X.509 短期 / 标准 = **`80` / `120 Gas`**（基准，未分片 X.509 桶超载时独立 `1×..=4×` 拥堵乘数）。
- **`0-Gas` 优先紧急吊销**：不受网关常规出块限流与零余额限制。通过 `POST /acme/revoke-cert` 吊销证书，通过 `POST /pki/iccsa/revoke` 吊销智能体凭证。核验 X.509 叶证书时查看签发 CA 的 CRL，核验 MTC 时查看对应轨道的签名吊销状态，核验智能体凭证时查看身份 URI 所绑定的凭证记录。
- **外部账户绑定（`HS256` EAB）与企业无感代付**：将新 ACME 账户绑定到企业代付凭据，支持链下法币结算。MTC Profile 须提交 `ML-DSA-44` CSR，传统 X.509 Profile 须提交 `ML-DSA-65` CSR。


### 2.3 不可逆量子棘轮（`pq_lock`）与防锁死护栏

- 账户可先用经典 **`ES256`（NIST P-256，`COSE -7`）** 注册以兼容现有设备与 ACME 客户端。
- 添加 **`ML-DSA-65`（`COSE -49`，RFC 9964）** 密钥并开启 `pq_lock = true` 后，经典 `ES256` 将**永久禁止**执行**任何**状态变更操作（包括转账、解押、发证、轮换、添加新的经典密钥）。
- **凭证护栏**：
  - 已存在的凭证 ID **永远不会被覆盖**，同一公钥不能重复绑定，每个账户最多 16 把凭证；ACME `keyChange` 走与链上交易相同的护栏；
  - `RevokePasskey` 禁止删除账户的**最后一把凭证**；当 `pq_lock = true` 时，禁止删除**最后一把 `ML-DSA-65` 凭证**；
  - 每笔交易执行后都会重新检查凭证不变量；
  - 强烈建议在开启 `pq_lock` 前添加至少 2 把后量子硬件密钥，并通过 `tx set-guardian` 绑定守护者账户。

### 2.4 区块、系统操作与可重放性

- 在线区块携带可还原的用户交易，以及全部 **29 类强类型系统操作**（水龙头、ACME 开户与欢迎销毁、EAB 赞助账户初始化、高度-8 瓦片 MTC 日志追加/轮换/清理、证书注册表记录与归属、身份绑定与取代、吊销、`keyChange`、验证者罚没、临时信标批次注册/种子提交/结算、多主钥 `PQ-TKD` 生命周期/交接/争议操作、后量子 TSA 时间戳锚定、公共 UTC 时间锁密钥归档，以及 Simplex 门限命令与网关订单），统一由区块状态根（`RTA-BLOCK-STATE-ROOT-V8|`）承诺。网关绝不会绕过区块直接修改账本。
- 已认证 L1 验证者通过 `SubmitBeaconSeed` 签名交易补交种子需支付 `50 Gas`，提议者系统操作免费。任意账户对同一摘要重复提交经认证的 TSA 请求均可免费获取原始锚点。
- `GET /chain/blocks` 的 `system_op_kinds` 字段列出每块包含的系统操作类型；`GET /chain/block/{h}` 在区块仍保留于内存时（最近 128 块）返回完整区块体。
- `Chain::replay_block` 可从父状态逐块重新执行并要求结果完全一致；系统操作仍由运营方授权（非用户签名），且重放方需要相同的创世配置。

---

## 3. 节点启动与 HTTPS 反向代理部署

### 3.1 `rta-core --serve` 参数一览

单机模拟器强制要求**同时**传入 `--dev-single-host-direct-sign` 与 `--dev`（确认单机 Root/ICA 与 `PQ-TKD` 测试密钥均由本地 `genesis_seed` 派生）。首次运行请使用空目录。多机部署（`--genesis`、`rta-signer` 仪式、驱动进程与补池维护）见[多进程说明](threshold-protocol-21.zh-CN.md)。

默认即为**安全配置**：公网 DNS HTTP-01（含 SSRF 屏蔽）、CAA 校验、无水龙头、无欢迎赠送、无 EAB 密钥。

| 参数                         | 默认值                       | 说明                                                                                                        |
| :--------------------------- | :--------------------------- | :---------------------------------------------------------------------------------------------------------- |
| `--dev-single-host-direct-sign` | 关闭                      | 显式启用独立隔离的单机开发签名器（需配合 `--dev`）                                                          |
| `--bind <IP:PORT>`           | `127.0.0.1:18880`            | 节点 HTTP 监听地址                                                                                          |
| `--public-url <URL>`         | `http://<bind>`              | 反向代理后的对外基础 URL（用于校验 ACME JWS `url` 与生成证书 AIA/CDP）                                      |
| `--dns-resolver <IP:PORT>`   | 公网模式下使用 `/etc/resolv.conf` 的首个 nameserver 做 CAA | 启用 RFC 8555 `dns-01` TXT 查询与 RFC 8659 CAA 校验（如 `1.1.1.1:53`），解锁泛域名 `*.example.com`；校验应答来源与 question 段，截断时回退 TCP |
| `--data-dir <PATH>`          | 内存模式                     | 开启原子 CBOR 持久化（`state.cbor`、`devnet_keys.cbor`、`vaults/{root,ica,mirrors}/`、`wal/replica-*.wal`） |
| `--target-gas-per-window <GAS>` | `10000`                   | 新创世的初始 1 小时窗口目标 Gas                                                                             |
| `--sponsor-eab <KID:SECRET>` | 无                           | 注册 HS256 Sponsor EAB 密钥（可重复传入）                                                                   |
| `--operator-token <TOKEN>`   | 无（未开启 `--dev` 时禁用）  | 运维鉴权 Bearer Token（`Authorization: Bearer <TOKEN>`），保护 `POST /pki/mtc/{track}/{advance-landmark,rotate-log,prune-expired}`（未授权返回 `401`/`403`） |
| `--mtc-landmark-interval-secs <SECS>` | `3600`              | 后台发布地标、轮换和清理日志的间隔秒数。设为 `0` 可关闭后台调度，ACME finalize 仍会检查条目数阈值。 |
| `--mtc-max-log-age-days <DAYS>` | `30`                      | 首个地标发布满指定天数且地标覆盖全部条目后，后台调度器轮换日志（`0` 表示不按时间轮换）。旧日志的最后一张证书过期超过 7 天后可清理。 |
| `--mtc-max-log-entries <N>`  | `0`（关闭）                  | 按条目数轮换的阈值。并发订单可能使条目数超过阈值。关闭后台调度后，finalize 仅在地标覆盖全部条目时轮换。 |
| `--dev`                      | 关闭                         | **仅限本机开发**：等价于 `--loopback-http01 --enable-faucet --auto-fund --devnet-sponsor`，并启用公开测试运维口令 `rta-devnet-operator-token-v3` |
| `--loopback-http01`          | 关闭                         | 对**任意域名**都向 `127.0.0.1:<http01-port>` 发起 HTTP-01 校验（仅限本机测试）                               |
| `--http01-port <PORT>`       | `18881`                      | 回环 HTTP-01 测试端口                                                                                       |
| `--enable-faucet`            | 关闭                         | 开启无鉴权的 `POST /chain/faucet`                                                                           |
| `--auto-fund`                | 关闭                         | 新建非 EAB ACME 账户的欢迎赠送（50 RTA + 1,000 Gas）                                                        |
| `--devnet-sponsor`           | 关闭                         | 注册公开已知的 `devnet-sponsor-1` EAB 密钥（`rta-devnet-sponsor-hmac-secret-v4`，创世预充 `10,000 RTA`）     |

> `--public-http01`、`--strict-billing`、`--no-faucet` 仍可传入以兼容旧脚本，但已是默认行为（空操作）。启动时节点会醒目打印所有已开启的不安全开发选项。

### 3.2 前置 HTTPS 反向代理（Caddy 示例）

> **安全警告**：严禁将开启了 `--dev`（会激活免鉴权水龙头、回环 HTTP-01、公开测试 EAB 密钥 `devnet-sponsor-1` 以及公开测试运维口令 `rta-devnet-operator-token-v3`）的实例暴露到公网。请始终传入高强度随机 `--operator-token`，并在反向代理侧严格限制访问来源。

```bash
./target/ci/rta-core --serve --dev-single-host-direct-sign --dev \
  --bind 127.0.0.1:18880 \
  --public-url https://acme.example.org \
  --dns-resolver 1.1.1.1:53 \
  --operator-token "<高强度随机-operator-token>" \
  --data-dir /var/lib/rta-devnet \
  --sponsor-eab "partner-1:<高强度随机密钥>"
```

请注意，单机模拟器（`rta-core`）强制要求 `--dev` 并会启用上述开发默认值——隔离联调时请严格将其置于内网 ACL 或本机隧道之后；联网测试网请部署多进程 `rta-validator` + `rta-signer` + `rta-gateway` 栈。

对应 `Caddyfile`：

```caddyfile
acme.example.org {
    reverse_proxy 127.0.0.1:18880
}
```

---

## 4. ACME v2 证书自动化指南

### 4.1 支持的算法与客户端兼容性

| 项目                    | 支持范围                                                                                                                                         | 说明                                                                                                                                         |
| :---------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------- |
| **ACME 账户 JWS**       | `ML-DSA-65`（RFC 9964 `kty: AKP`）、**`ES256`（NIST P-256 `kty: EC`）**                                                                          | 兼容标准 `ES256` ACME 客户端（Certbot / Caddy / Lego 等）；`ES256` 账户可通过 `POST /acme/key-change` 一键升级为 `ML-DSA-65` 并开启 `pqLock` |
| **CSR 公钥算法**        | **MTC** Profile 采用 **`ML-DSA-44`**（RFC 9881 OID `2.16.840.1.101.3.4.3.17`，参数省略）；传统 X.509 Profile 采用 **`ML-DSA-65`**（OID `2.16.840.1.101.3.4.3.18`，参数省略） | 需使用 OpenSSL 3.5+ / 4.1+ 或 `cryptography>=50.0` 生成 `ML-DSA-44` / `ML-DSA-65` PKCS#10 CSR |
| **质询类型**            | `http-01`、`dns-01`（含泛域名 `*.example.com`）                                                                                                  | 泛域名仅开放 `dns-01`；`http-01` 多节点并行校验并要求 **全部 SAN 的重叠法定人数 ≥ 9/13**                                                     |
| **CAA（RFC 8659）**     | `issue` / `issuewild`、CNAME 链、critical 标志                                                                                                   | 发证机构标识为 `rootance.org`；校验在挑战前进行，finalize 时要求结果不超过 8 小时（BR §3.2.2.8）                                     |
| **外部账户绑定（EAB）** | `HS256`（RFC 8555 §7.3.4）                                                                                                                       | 绑定后由 Sponsor 账户自动代付并销毁 `RTA`                                                                                                    |
| **X.509 与 MTC 扩展**   | 126-bit 随机 X.509 序列号（或确定性 `(log_number << 48) \| index` MTC 序列号）、严格 EKU 隔离、**CDP**（X.509 叶证书 → `/pki/crl.pem`，ICA → 根 CA 签发的 `/pki/root-crl.pem`；MTC 吊销 → CA 签名的 `/pki/mtc/{track}/cosigners.json`）、**AIA `caIssuers`**（`/pki/ica.pem`）、MTC CA 日志前缀发现扩展（`1.3.6.1.4.1.64829.2.2`） | DV 证书自动剥离未验证的 `O`/`C` 字段，拒绝未验证邮箱 SAN；有效期含首尾计算 |

### 4.2 证书 Profile 选型（`/acme/new-order` 的 `profile` 字段）

| `profile`              |        有效期         | EKU                         | 允许 `uri` SAN | 格式与适用场景                                    |
| :--------------------- | :-------------------: | :-------------------------- | :------------: | :------------------------------------------------ |
| `tls-server`（默认）   | 90 天（≤ 100 天红线） | 纯 `serverAuth`             |       否       | 标准 `ML-DSA-65` X.509v3 HTTPS 服务端             |
| `shortlived`           | 7 天（恰为 604,800 秒） | 纯 `serverAuth`           |       否       | `ML-DSA-65` X.509v3 BR 短期证书 + ARI 自动续期    |
| `mtc`（`mtc-track-a`） | 7 天（Track A `<PEN>.1`） | 纯 `serverAuth`         |       否       | IETF PLANTS Standalone + 0 签名地标 MTC（`log 1..=32768`） |
| `mtcShortlived`        | 7 天（Track A `<PEN>.1`） | 纯 `serverAuth`         |       否       | 显式短期 Track A IETF PLANTS MTC（`log 1..=32768`） |
| `mtcServer`            | 45 天（Track A `<PEN>.1`，≤ 47 天） | 纯 `serverAuth` |       否       | 标准 Track A 服务端 IETF PLANTS MTC（`log 1..=32768`） |
| `tls-client`           |         90 天         | 纯 `clientAuth`             |     **是**     | Track B 客户端 / Agent X.509v3 身份认证           |
| `mtls`                 |         90 天         | `serverAuth` + `clientAuth` |     **是**     | Track B 微服务 / SPIFFE 双向 mTLS（非公共浏览器） |
| `mtcClient`            | 90 天（Track B `<PEN>.2`） | 纯 `clientAuth`        |     **是**     | 主权 Track B 纯 `clientAuth` IETF PLANTS MTC（`log 32769..=65535`） |
| `mtc-track-b`          | 90 天（Track B `<PEN>.2`） | `serverAuth` + `clientAuth` |   **是**     | 主权 Track B 双 EKU IETF PLANTS MTC（`log 32769..=65535`） |

上表列出了 `/acme/directory` 广告的全部 **10 个**主 profile 键（`mtc` 与 `mtc-track-a` 共用同一 7 天 Track A 行为；同时也兼容 `mtc-shortlived`、`mtc-server`、`mtc-client`、`mtcMtls` 等别名）。

`uri` SAN 的主机部分必须是同一订单中已验证的 DNS 名称（如 `spiffe://gw-1.dmsg.net/agent` 需要订单包含并验证 `gw-1.dmsg.net`）。

### 4.3 典型 ACME 流程与动态 ARI

1. **`GET /acme/directory`** 获取端点与支持的 `profiles`、`supportedChallenges`。
2. **`HEAD /acme/new-nonce`** 获取一次性 `Replay-Nonce`。
3. **`POST /acme/new-account`** 使用 `ML-DSA-65` 或 `ES256` JWK 开户（可选附带 `externalAccountBinding`）。链上账户以 `RegisterAccount` 系统操作写入区块。
4. **`POST /acme/new-order`** 提交 `identifiers`（`dns` 及 Track B `uri`）与 `profile`。
5. **`POST /acme/authz/{id}`** → 部署 `http-01` 文件（`/.well-known/acme-challenge/{token}` 内容 `{token}.{thumbprint}`）或 `dns-01` TXT 记录（`_acme-challenge.{base_domain}` 内容 `base64url(SHA256(keyAuth))`）→ **`POST /acme/chall/{id}`**：先做 CAA 校验（禁止时返回 `urn:ietf:params:acme:error:caa`），随后 13 节点 dACME 并行核验（网络 I/O 不持有全局锁；仅 `pending` 状态的授权可触发）。
6. **`POST /acme/finalize/{id}`** 在 MTC Profile（`mtc*`）下提交 `ML-DSA-44` DER CSR，在传统 X.509 Profile 下提交 `ML-DSA-65` DER CSR。节点依次：确认 CAA 结果在 8 小时内 → 只读预检 `Gas` 余额或 EAB Sponsor（短期 `mtc`/`mtc-track-b` 扣 `2 Gas`，X.509 `shortlived` 扣 `80 Gas`，90 天 X.509 扣 `120 Gas`）→ 生成 `AppendMtcLogEntry` 并向外部独立 Mirror Cosigner 收集 `CosignedSubtree` 协签（Track A 镜像法定人数 `< 2` 时严格失败关闭，不降级）或执行 `9-of-13` 门限 X.509 签名 → 在**同一区块**中原子写入证书记录、证书归属、身份绑定与手续费。签名失败或镜像不足不扣费、不留“幽灵”记录。返回 `certificate`、`rtaSerialHex`、`rtaAriCertId`（基于 DER `AKI` + 最短 DER 序列号计算的 RFC 9773 ID）与 `rtaFeeReceipt`。
7. **`GET /acme/renewal-info/{rtaAriCertId}`**（RFC 9773 ARI）：正常证书返回 2/3 生命周期处的建议续期窗口（附 `Retry-After: 21600`）；**一旦证书被吊销，建议窗口立即切换为 `[now, now + 1h]`**。
8. **`POST /acme/revoke-cert`** 接受原因码 `0, 1, 3, 4, 5, 9`，其余值返回 `badRevocationReason`。网关先记录吊销操作，再更新 ARI。吊销传统 X.509 叶证书时重签签发 CA 的 CRL，吊销 MTC 时更新对应轨道的签名吊销状态。
9. **`POST /acme/key-change`**（RFC 8555 §7.3.5）：通过嵌套内层 JWS 将 `ES256` 账户无损升级至 `ML-DSA-65`（内层 payload 加 `"pqLock": true` 可同步开启不可逆量子棘轮）。

完整可运行的 Python 示例（含 `ML-DSA-65`、`ES256`、`EAB`、`DNS-01` 泛域名、CAA、`keyChange`、`mTLS`、吊销、质押奖励与账户证明）见 [`scripts/e2e_acme_client.py`](../scripts/e2e_acme_client.py)。

### 4.4 使用 OpenSSL 4.1+ / `rta-cli` 校验证书

```bash
# 方式 A：使用 rta-cli 离线校验 ML-DSA-65 签发签名
./target/ci/rta-cli verify cert \
  --cert certs_out/leaf_dmsg.pem \
  --issuer certs_out/ica_apac.pem

# 方式 B：使用 Python cryptography (OpenSSL 4.1+) 执行完整 RFC 9881 + RFC 5280 路径校验
python3 -B scripts/verify_openssl.py

# 下载实时根证书、中间 CA、签发 CA 的 CRL 与根 CA 签发的 CRL
curl -s http://127.0.0.1:18880/pki/root.pem     -o root.pem
curl -s http://127.0.0.1:18880/pki/ica.pem      -o ica.pem
curl -s http://127.0.0.1:18880/pki/crl.pem      -o crl.pem
curl -s http://127.0.0.1:18880/pki/root-crl.pem -o root-crl.pem
```

两份 CRL 的有效期均为 7 天。读取任一 CRL 时，网关会刷新已满 3.5 天的列表。每次重签都会递增 `cRLNumber`。

---

## 5. Track B 开发者实战（Agent 身份、mTLS、MTC、PQ-TKD、轻客户端）

### 5.1 AI Agent `PQ-ICCSA` 身份凭证全生命周期

`PQ-ICCSA` 身份记录在链上**身份注册表**中，由 `43-of-64` 后量子快速共识平面即时认证。谁可以绑定哪个 URI：

| URI 形式                                          | 规则                                                                                          |
| :------------------------------------------------ | :-------------------------------------------------------------------------------------------- |
| `scheme://<dns-name>/...`、`did:web:<dns-name>`   | 同一 ACME 账户必须持有该主机的有效授权（证明域名控制权）；新的证明会转移所有权               |
| `rta://<AccountId>/...`                           | 仅该 `AccountId` 本人，保留大小写                                                                         |
| `urn:<nid>:<nss>`、`did:<method>:<id>`（非 web）  | 先到先得，之后仅所有者可重新绑定；吊销后所有权保留，防止被抢注                               |
| `dns:...`                                         | 保留给 ACME 验证结果，不能手动注册                                                            |

重新绑定（轮换或域名转移）会在同一区块中以 `superseded (4)` 吊销旧记录，旧的离线凭证随即失效。

```bash
# 1. 注册 Agent 身份凭证（自动创建并缓存关联 ACME kid）
#    agent://planner.dmsg.net/core 需要该账户已通过 ACME 验证 planner.dmsg.net；
#    不想做 DNS 验证时可改用 urn:dmsg:planner 或 rta://<你的 AccountId>/planner
./target/ci/rta-cli iccsa register \
  --key ./alice.json \
  --uri "agent://planner.dmsg.net/core" \
  --spki-hash "1111111111111111111111111111111111111111111111111111111111111111"

# 2. 公开查询凭证与 SMT 包含证明
./target/ci/rta-cli iccsa get --uri "agent://planner.dmsg.net/core"

# 3. 密钥轮换（仅原拥有者账户可调用，旧记录被 superseded）
./target/ci/rta-cli iccsa rotate \
  --key ./alice.json \
  --uri "agent://planner.dmsg.net/core" \
  --spki-hash "2222222222222222222222222222222222222222222222222222222222222222"

# 4. 吊销凭证（更新可验证证书注册表与 CRL）
./target/ci/rta-cli iccsa revoke \
  --key ./alice.json \
  --uri "agent://planner.dmsg.net/core" \
  --reason 1
```

离线校验 `PQ-ICCSA` 凭证时应要求共识证明足够新（默认最多 1,800 个区块，约 1 小时），避免接受过期的历史状态。

### 5.2 IETF PLANTS 默克尔树证书与 `C2SP mtc-tlog` 离线验签

使用 `profile: "mtc"`（Track A `<PEN>.1`，`log_number 1..=32768`）或 `profile: "mtc-track-b"`（Track B `<PEN>.2`，`log_number 32769..=65535`）发起 ACME 订单时，网关将规范 `MTCLogEntry` 封入高度 8（`8,192 B` 不可变瓦片）`C2SP mtc-tlog` 日志存储，立即返回 **Standalone MTC**（`id-alg-mtcProof = 1.3.6.1.5.5.7.6.67`，含 CA Cosigner + `>= 2` 独立 Mirror Cosigners 协签）及 `Link: <.../acme/cert/{id}/landmark>; rel="acme-optional-alternate"` 响应头；在地标推进前访问该链接返回 `HTTP 202 Accepted` + `Retry-After`，地标生成后返回 **0 签名 Landmark-Relative MTC**（`HTTP 200 OK`）：

```bash
# 拉取双轨 MTC 树头元数据、RFC 9925 无签名 MTC CA 信任锚证书、协签者名单、检查点与 C2SP 地标序列
./target/ci/rta-cli mtc tree-head --out ./tree_head.json
./target/ci/rta-cli mtc ca --track track-a --out ./track_a_ca.pem
./target/ci/rta-cli mtc cosigners --track track-a --out ./track_a_cosigners.json
./target/ci/rta-cli mtc checkpoint --track track-a --out ./checkpoint.txt
./target/ci/rta-cli mtc landmarks --track track-a --out ./landmarks.txt

# 强制带时钟锚定的 12 步验证器（默认要求本地钉住 --ca 与 --cosigners；兼容 Standalone CA + >=2 独立 Mirror 协签与 0 签名 Landmark-Relative MTC）
./target/ci/rta-cli mtc-verify \
  --cert ./mtc_cert.pem \
  --ca ./track_a_ca.pem \
  --cosigners ./track_a_cosigners.json
```

`mtc-verify` 加 `--save-evidence proof.json` 可导出本张证书的验证材料。离线时使用相同证书、CA 和镜像公钥，改传 `--evidence proof.json`，撤销状态过期须更新。Track B 默认日志号为 32769。

> **C2SP 检查点与扩展 Profile 说明**：Rootance 在 `/mtc/{track}/{log_no}/*` 下对外提供标准 `c2sp.org/signed-note` 检查点（`<origin>\n<size>\n<base64_root>\n\n— <signer_name> <base64(key_id_4B || timestamp_u64_be || sig)>`）与高度 8（`8,192 B`）`C2SP tlog-tiles` 静态瓦片，MTC CA 共签与独立镜像共签统一采用 C2SP **`0x06` `ML-DSA-44`（`2,420 B` 签名）**（绑定 `0x06` 公钥哈希 4 字节 `key_id` 与镜像独立见证时间戳，对齐 `c2sp.org/mtc-tlog` 与 Chrome CQRP，`MT-08`），使用 Rootance IANA PEN `56555`（CA ID `56555.<track>`，日志 `56555.<track>.0.<log_no>`，以及 C2SP 日志前缀扩展 OID `1.3.6.1.4.1.64829.2.2` 的 ASN.1 `SEQUENCE OF IA5String` 编码），而传统 X.509 CA 密钥与账户凭证保持 NIST Level 3 `ML-DSA-65`。`rta-cli verify mtc` 与 `rta-cli mtc-verify` 默认强制要求本地钉住 `--ca` 与 `--cosigners`（同时支持 `--checkpoint-file` / `--landmarks-file` / `--revocation-status` 纯离线验签；仅做无锚结构检查需显式传入 `--allow-unpinned`）。信标、时间戳和账户证明默认要求提供相应的信任锚，见 [§5.4](#54-轻客户端账户证明)。

多机验证者可按轨道配置 [检查点信任文件](merkle-tree-certificates.zh-CN.md)（`--mtc-trust`）。`mtc-verify` 优先发现 HTTPS 地址。内置客户端不提供 TLS，可使用离线证据，或显式指定受控环境中的 HTTP 地址。信标和 TSA 的 CBOR 验证默认拒绝未固定的信任锚（`SIMPLEX_PROOF_UNPINNED`）。`--allow-unpinned` 仅用于诊断。

### 5.3 Module-MP12 门限身份加解密

发送方使用已认证的主公钥及目标作用域离线加密。接收方申请提取，使用本地传输私钥恢复身份密钥，核对代数等式和范数后即可离线解密。提取前后的本地运算和在线等待分别计时。[性能实验](research/pq-tkd/README.md)

**PQ-TKD 选项**：使用已固定的主公钥文件，自定义链请指定 `--chain-id`。为 `tkd encrypt` 和 `tkd decrypt` 同时指定 `--envelope` 可启用带主钥标识的规范 CBOR 格式（加密须指定结构化作用域；只有显式选择 `--public-pulse` 才会将 UTC 时间锁向上对齐到主钥网格）。对 UTC 文件，`timelock-encrypt` 支持 `--envelope` 或 `--master-key-id <64个十六进制字符>`（`timelock-decrypt` 自动识别格式；信封必须使用已固定的本地 `--mpk`）。参见[PQ-TKD 使用指南](pq-tkd.zh-CN.md)。

```bash
# 0. 保存一次网络 MPK，使 encrypt/decrypt/timelock-encrypt/timelock-decrypt 可 100% 离线运行（0 RPC）
curl -fsS http://127.0.0.1:18880/pki/tkd/mpk -o ./mpk.json

# 1. 纯离线加密（0 STARK，0 RPC；支持 --scope-account / --scope-domain / --scope-timelock）
./target/ci/rta-cli tkd encrypt \
  --mpk ./mpk.json \
  --key ./alice.json \
  --suffix "vault-2026" \
  --message "top-secret-api-token" \
  --out ./vault.ct.json

# 2a. 一次提取可复用身份私钥（0600 权限原子落盘），随后本地 0-RPC 无限次离线解密：
./target/ci/rta-cli tkd extract-key \
  --key ./alice.json \
  --mpk ./mpk.json \
  --suffix "vault-2026" \
  --out ./alice_vault.sk.json
./target/ci/rta-cli tkd decrypt \
  --mpk ./mpk.json \
  --sk-id ./alice_vault.sk.json \
  --ct ./vault.ct.json

# 2b. 或使用单命令便捷一步派生解密：
./target/ci/rta-cli tkd derive \
  --key ./alice.json \
  --ct ./vault.ct.json

# 3. 公共 UTC 物理时间锁（离线指向 Unix 时间戳加密；经 --public-tpk 归档一次后全网可经 /chain/timelock/utc/{secs} 离线解密）：
UNLOCK_UTC=$(($(date +%s) + 2))
./target/ci/rta-cli tkd timelock-encrypt \
  --mpk ./mpk.json \
  --unlock-utc "$UNLOCK_UTC" \
  --message "embargoed-release-secret" \
  --out ./timelock.ct.json
sleep 3
./target/ci/rta-cli tkd extract-key \
  --key ./alice.json \
  --mpk ./mpk.json \
  --scope-timelock-utc "$UNLOCK_UTC" \
  --public-tpk \
  --out ./timelock.sk.json
./target/ci/rta-cli tkd timelock-decrypt --mpk ./mpk.json --ct ./timelock.ct.json

# 4. 后量子随机信标与可信时间戳服务（PQ TSA）：
./target/ci/rta-cli beacon get --out ./beacon_latest.json
./target/ci/rta-cli beacon verify --proof ./beacon_latest.json --domain "raffle-v1" --trusted-pk ./devnet.json
./target/ci/rta-cli beacon tsa --key ./alice.json --file ./vault.ct.json --out ./tsa_token.json
./target/ci/rta-cli verify timestamp-token --token ./tsa_token.json --file ./vault.ct.json --trusted-pk ./devnet.json
```

> 使用 27 位模数切换压缩编码时，紧凑密文比明文多 36,560 字节。委员会换届重分享保留原主公钥。签名者使用新届材料交付身份密钥。

`extract-key` 和 `derive` 可加 `--async`：异步提交收费请求，再轮询结果。

### 5.4 轻客户端账户证明

`rta-cli verify account-proof` 自动识别单机 JSON、多节点 JSON 和二进制 CBOR。用 `--id` 从网关获取证明，或用 `--proof` 读取本地文件。离线时也可以指定 `--id`，以核对证明所属的账户。验证账户不存在时必须提供 `--id`，成功后返回 `exists: false` 和 `account: null`。

单机网关返回 `V8StateProof`。CLI 核对账户记录和状态树路径，重算区块状态根，再验证终局签名。请从创世文件等可信渠道独立取得共识公钥摘要。账户在最近区块之后发生变化时，网关返回 HTTP 409，可稍后重试。

```bash
./target/ci/rta-cli verify account-proof --id "$ALICE_ID" --consensus-pk-digest "$PK_DIGEST"
```

多节点网关返回 QMDB 证明。CLI 先验证 Simplex 区块头，再对照其中的状态根验证账户键。余额和凭证数量来自已验证的账户记录，忽略 JSON 外层展示字段。

```bash
# 从网关获取 CBOR，使用本地已核验的验证者列表验证 ML-DSA 终局签名
./target/ci/rta-cli verify account-proof --id "$ALICE_ID" --cbor --omit-pks --trusted-pk validators.json
# 请求已缓存地标覆盖的证明
./target/ci/rta-cli verify account-proof --id "$ALICE_ID" --known-landmark 7 --landmarks anchors.cbor --trusted-pk validators.json --wots-root "$WOTS_ROOT"
# 离线验证内嵌 STARK 的证明
./target/ci/rta-cli verify account-proof --proof account.cbor --id "$ALICE_ID" --wots-root "$WOTS_ROOT"
```

网关会根据可用地标选择终局证明。`--landmarks` 可读取已独立核验的锚点或待验证的地标记录。`--wots-root` 指定绑定验证者数量的 32 字节信任锚。缺少所需信任锚时默认以非零状态退出。仅在诊断时使用 `--allow-unpinned`，未钉定的结果显示为 `UNPINNED`。显式指定的信任锚不匹配仍会失败。

---

## 6. `rta-cli` 命令行与 Passkey 账户手册

全局参数：`--url <URL>`（默认 `http://127.0.0.1:18880`）与 `--format <json|cbor>`（兼容 `RTA_FORMAT` 环境变量与 `--json` / `--cbor` 别名；面向人机交互默认为 `json`，并自动拒绝 `--format` 与 `.json`/`.cbor` 文件扩展名冲突的混用调用）。所有私钥文件在 Unix 系统上以 `0600` 权限按同构 JSON 或 CBOR 原子写入。

| 命令                  | 用途                                               | 关键参数                                                                                             |
| :-------------------- | :------------------------------------------------- | :--------------------------------------------------------------------------------------------------- |
| `threshold`           | 提交或查询 Simplex 门限订单（`order` / `status`）  | `order --file <f.json\|cbor>`（兼容 `--cbor-file` 别名）或 `status --call-id <id> [--validator-keys <json> --chain-id <id> --delivery-out <f> --aggregate-out <f>]` |
| `keygen`              | 生成 `ML-DSA-65` 或 `ES256` 密钥文件               | `--alg mldsa65\|es256 --out <file> [--cred-id <id>] [--prefix/--suffix <pat>]`（所有选项均需显式传值） |
| `status`              | 查看链高度、单调墙钟槽、共识公钥摘要与 P2P 在线状态 | `[--url <url>] [--out <file>]`                                                                       |
| `faucet`              | 本地开发网注册/注资账户（节点需 `--enable-faucet` / `--dev`；自动附 PoP） | `--key <file> [--liquid <RTA>] [--bond <RTA>] [--gas <UNITS>] [--pq-lock]`                            |
| `account`             | 查询账户 `RTA`/`Gas`/质押余额、已登记凭证、`pq_lock`、nonce 与守护人 | `--key <file>` 或 `--id <22-b64url>`（支持 `--id=-xxx`）`[--out <file>]`                             |
| `vanity`              | 多线程零私钥并行挖取靓号 `AccountId`               | `--key <file>` 或 `--alg <alg> --pubkey <hex>`，配 `--prefix/--suffix [--ignore-case] [--threads N]`（所有选项均需显式传值） |
| `blocks`              | 分页查询已终局区块摘要（含系统操作类型）           | `[--from 0] [--limit 20]`                                                                            |
| `audit-smt`           | 导出证书注册表全量记录与吊销日期                   | `[--url <url>]`                                                                                      |
| `reserve-votes`       | 查询活跃 L1 验证者 `gas_price_urta` 单价投票与法定人数中位数 | `[--url <url>]`                                                                              |
| `genesis`             | 配置并核验未封存的创世快照                         | `set-target-gas`、`set-min-bonds`、`validate-mainnet`，详见 [门限协议 21](threshold-protocol-21.zh-CN.md) |
| `tx`                  | Passkey 交易：`transfer`、`burn-gas`、`transfer-gas`、`set-reserve-rate`、`add-key`、`revoke-key`、`set-guardian`、`register-account`、`bond`、`unbond`、`bond-l2`、`unbond-l2`、`delegate`、`undelegate`、`redelegate`、`claim`、`claim-rewards`、`replenish-tkd`、`submit-tkd-dispute`、`register-l2-signer` | `--key <f> ... [--format json\|cbor]`（`burn-gas --gas <N> [--to <id>] [--max-rta <RTA>]`；`transfer-gas --to <id> --gas <N>`；`transfer --to <id> --amount <RTA>`；`set-reserve-rate --rate <RTA>`；`replenish-tkd` / `submit-tkd-dispute` / `register-l2-signer` 使用 `--file <f.json\|cbor>`） |
| `iccsa`               | `register` / `rotate` / `get` / `revoke`           | 详见 [§5.1](#51-ai-agent-pq-iccsa-身份凭证全生命周期)                                                |
| `mtc`                 | `tree-head`（`--cbor`）/ `ca` / `cosigners` / `checkpoint` / `landmarks` | 仅 `tree-head` 支持 `--cbor` / `--format cbor`；其余返回 PEM、JSON 或 C2SP `text/plain` |
| `mtc-verify`          | 带时钟锚定的 12 步 IETF PLANTS 离线校验器          | `--cert <pem> --ca <pem> --cosigners <json>`（或显式 `--allow-unpinned`）                            |
| `tkd`               | `verify-key` / `keygen-tpk` / `register-tpk` / `reserve-use` / `encrypt` / `extract-key` / `request-key` / `recover-key` / `decrypt` / `derive` / `timelock-encrypt` / `timelock-decrypt` | 详见 [§5.3](#53-module-mp12-门限身份加解密)与 [PQ-TKD 指南](pq-tkd.zh-CN.md)（`--mpk` 离线、`--tpk-id <hex> --tsk <f>` 用于登记句柄） |
| `beacon`              | `landmarks` / `get` / `verify` / `tsa` / `tsa-get` / `verify-tsa`（后量子随机信标与可信时间戳） | `landmarks --format cbor --trusted-pk validators.json [--out <f>]`、`get [--round R\|--height H] [--format cbor] [--known-landmark L]`、`verify --proof <f> [--landmarks <f>]`、`tsa --key <f> --file <f>`、`tsa-get --file <f> [--format cbor] [--known-landmark L]` |
| `gov`                 | G1 团队投票、G2 协议治理与 G3 密封投票             | 详见 [§8](#8-进阶治理组织凭证与多机运维工作流)                                                       |
| `ov-ev`               | 组织（`OV`/`EV`）声明创建、查验与证书签发订单      | 详见 [§8](#8-进阶治理组织凭证与多机运维工作流)                                                       |
| `pq-auth`               | `pq-auth vectors` 公开互通向量核验                   | 切勿传入私密种子；详见 [§8](#8-进阶治理组织凭证与多机运维工作流)                                     |
| `verify`              | 离线密码学校验：`cert` / `mtc` / `account-proof` / `timestamp-token` | `--cert`/`--issuer`、`--cert --ca --cosigners`、`--id`/`--proof` 或 `--token <f> [--file <f>] [--trusted-pk <f>]` |

> **浏览器 WebAuthn / 平台级 Passkey 说明**：`POST /chain/tx` 直接校验包裹 `SignedPasskeyTx::signing_digest()` 的标准 RFC 9052 `COSE_Sign1`（`external_aad = "RTA-COSE-TX-V5|" || chain_id || sender || nonce`）。浏览器与设备端原生 WebAuthn 断言（`authenticatorData || SHA256(clientDataJSON)`）已通过 PQ-Auth SDK 层（`@rootance/pq-auth`）提供支持；链内核直接验签分支列入主网路线图。

---

## 7. 持久化存储、监控运维与原型边界

### 7.1 `--data-dir` 目录结构

```text
<data-dir>/
├── devnet_keys.cbor      # 权限 0600、原子写入；32B 创世种子 + 公开 CA/证明者元数据（严禁用于生产！）
├── state.cbor            # 原子写入（.tmp + fsync + rename）的 RFC 8949 规范 CBOR 全量快照（带格式头门禁校验）
├── vaults/
│   ├── root/replica-*.cbor   # 独立隔离的 11-of-16 Root CA 副本密钥库（网关内存零私钥分片驻留）
│   ├── ica/replica-*.cbor    # 独立隔离的 9-of-13 Issuing CA 副本密钥库与预签名槽分片
│   └── mirrors/mirror-*.cbor # 独立隔离的外部 MtcMirrorCosignerDaemon 密钥库与已校验默克尔前沿
└── wal/
    ├── replica-1.wal     # 每副本独立 fsync 追加墓碑日志（B:<bundle_id> / V:<tkd_session>）
    ├── ...
    └── replica-13.wal
```

- 重启时，节点先读取 `state.cbor`（启动时自动拒绝不兼容的存储格式头）并恢复双轨 IETF PLANTS 高度-8 瓦片日志与已签发检查点，校验 `ct_mmb_root`、凭证不变量与奖励池守恒；各 Root/ICA 副本及外部 Mirror Cosigner 各自加载独立隔离密钥库与 `wal/replica-*.wal`（`rta-signer` 使用 128 字节 `fixed::Journal`），**严格拒绝任何已消耗的 `bundle_id` 或 `tkd_session_id` 重放或覆盖**，随后从 `next_bundle_id` 起用 OS CSPRNG 自动补充新鲜预签名包。
- 内存与磁盘均有上限：单机模拟器保留最近 128 个完整区块、65,536 个区块摘要、65,536 个系统调用回执与 256 个共识签名，RPC nonce 防重放窗口为 `2^16`。
- `rta-cli` 当前内置轻量 HTTP 客户端仅支持明文 `http://`；生产反代 `https://` 下可使用 `curl` 或本地 TLS 隧道。

### 7.2 Prometheus 监控指标（`GET /metrics`）

| 指标名                                                                           | 类型            | 含义                                               |
| :------------------------------------------------------------------------------- | :-------------- | :------------------------------------------------- |
| `rta_block_height`                                                               | gauge           | 当前已终局 PoS-BFT 区块高度（与 2 秒物理墙钟槽解耦） |
| `rta_mtc_window_id`                                                              | gauge           | 当前滚动双轨 MTC 检查点窗口 ID                     |
| `rta_active_certificates` / `rta_revoked_certificates`                           | gauge           | 活跃 / 已吊销证书注册表记录数（`O(1)` 计数）       |
| `rta_presig_bundles_available`                                                   | gauge           | 当前可用 `9-of-13` 预签名包数量（低于 2 自动补池） |
| `rta_presig_refills_total`                                                       | counter         | 累计自动补充预签名包数量                           |
| `rta_total_supply_urta` / `rta_active_stake_urta`                                | gauge           | 总供应量 / 活跃质押+委托量（`uRTA`）               |
| `rta_cumulative_burned_urta`                                                     | counter         | 累计永久销毁量（`uRTA`）                           |
| `rta_gas_price_urta` / `rta_gas_mint_rate_urta`                                  | gauge           | 当前生效的质押法定人数门控 `RTA→Gas` 单价（`uRTA / Gas`） |
| `rta_base_block_reward_urta` / `rta_gas_supply_total`                            | gauge           | 当前平滑基础槽奖励（`uRTA`）/ 全网未消耗 `Gas` 总量  |
| `rta_gas_minted_total` / `rta_gas_consumed_total`                                | counter         | 累计铸造 / 累计消耗 `Gas` 总量                     |
| `rta_accounts_total` / `rta_http_requests_total`                                 | gauge / counter | 链上账户数 / HTTP 请求总数                         |
| `rta_certs_issued_total` / `rta_certs_revoked_total` / `rta_tkd_derived_total` | counter         | 签发 / 吊销 / `TKD` 派生计数                     |
| `rta_tkd_perturbation_slots_available`                                         | gauge           | 活跃副本中可用的最少 `PQ-TKD` 扰动槽位数         |

### 7.3 三级成熟度分层与主网路线图

当前代码库明确区分以下**三级部署与安全成熟度边界**：
1. **单机 ACME 模拟器（`rta-core --serve --dev-single-host-direct-sign --dev`）**：强制要求 `--dev`，在单台开发机上通过按副本独立隔离的密钥库（`vaults/{root,ica,mirrors}/`，网关结构体零私钥驻留；全部测试密钥由 `genesis_seed` 确定性派生）及外部独立 HTTP `MtcMirrorCosignerDaemon` 运行 Root（`11-of-16`）、ICA（`9-of-13`）与 `PQ-TKD`（`9-of-13`），用于本机快速 ACME / CLI 联调。
2. **多进程分布式 BFT 与门限节点栈（`crates/rta-node` + `crates/rta-mpc` + `crates/rta-zk`）**：通过 `X25519 + ML-KEM + ML-DSA`（`ML-KEM-768` / `ML-DSA-65`）后量子混合加密传输独立运行 `rta-validator`（Commonware `simplex` + 可归因 `ML-DSA-65` 投票 + 四支柱 `StorageEngine`）、`rta-signer`（`--ceremony` 无发牌方 MPC DKG / `--worker` RFC 9106 `Argon2id` `64 MiB` 加密密钥库配合 `0600` `--passphrase-file` + `128 B` `fixed::Journal` WAL + 乐观 `PQ-TKD` 与争议按需触发 `TkdExtractShareAir`）与无状态边缘代理 `rta-gateway`。
3. **尚未完成的主网上线前置门槛（严禁宣称已完成生产认证）**：
   - **外部独立第三方密码学审计**：对可追责 `rta-mpc` Profile P2 电路、Schur 补 Module-MP12 陷门 DKG/重分享及 `KoalaBear` 5 次扩域 Plonky3 AIR 进行正式第三方审计签字。
   - **认证 HSM、跨 ASN MPIC 与公共根库（Track A）**：集成 PKCS#11 / KMIP **FIPS 140-3 Level 3 HSM**、多视点（跨 ASN）DNS / HTTP / **CAA** 交叉核验（当前为单一解析器）、**`TLS-ALPN-01`** 与 WebTrust / ETSI / CCADB 年度审计。
   - **去特权 `SystemOp` 退役、守护人恢复与浏览器 WebAuthn**：将运维授权的网关 `SystemOp` 全面迁移为用户/验证者签名交易，补齐时间锁守护人多签恢复执行交易、原生浏览器 WebAuthn `authenticatorData || SHA256(clientDataJSON)` 验签以及自定义 Wasm/Move `PQ-TKD` 访问控制策略合约。

---

## 8. 进阶治理、组织凭证与多机运维工作流

### 分源质押、转委托与归属期锁仓

[分源质押记账](verifiable-records-reference.zh-CN.md#分源质押)自创世第 0 块原生启用。每项质押交易收 `1 Gas`，金额单位为 `RTA`（支持小数）：`bond` 与 `unbond` 操作 L1 验证者自绑（`14 天`物理冷却），`bond-l2` 与 `unbond-l2` 操作 L2 门限签名者自绑（`28 天`物理冷却），`delegate` 与 `redelegate` 通过签名参数 `--max-commission-bps`（默认取验证者当前佣金率）锁定最高可接受佣金率，并在活跃 L1 验证者名册内无冷却即时转委托、完整保留原入账治理成熟日期。

```bash
rta-cli tx bond-l2 --key key.json --amount 100
rta-cli tx unbond-l2 --key key.json --amount 1
rta-cli tx redelegate --key key.json --validator "$FROM" --to-validator "$TO" --amount 1 --max-commission-bps 1000
```

通过 `rta-cli account`（`GET /chain/account/{id}`）查看 `stake`（以及可选 `vesting` / `spendable_liquid_urta`）中各批次的解锁截止时间与 `l2_reward_active` 状态。`tx claim` 领取已到期冷却份额，`tx claim-rewards` 提取已累积的整单位 `uRTA` 奖励（即便本金处于 `VestingSchedule` 锁仓期，领取的奖励也可立即自由支配）。

### 签名者缺席停奖后恢复计奖

签名者连续两次缺席链上职责后会停止计奖，直到证明自己的密钥在线。证明由密钥库内的认证密钥签署，随当前 `StrongBeacon` 轮次失效，有效期约一分钟。先停止使用该密钥库的进程，再连续执行下面两条命令。所有打开该密钥库的 `rta-signer` 进程都要独占文件锁。若收到 `SIGNER_VAULT_BUSY`，请先停止占用进程。进程退出会释放锁，请保留目录中的 `.rta-signer.lock`。`OPERATOR` 是质押并登记该席位的账户，`ENDPOINT` 是要公布的端点提示。

```bash
rta-signer --register-l2 "$OPERATOR" --endpoint "$ENDPOINT" --chain-id "$CHAIN" \
  --validator-rpc "$VALIDATOR" --vault-dir "$VAULT" --passphrase-file "$PASS" > register.cbor &&
  rta-cli tx register-l2-signer --key operator.json --file register.cbor --url "$GATEWAY"
```

新签名者完成 L2 质押后，也用这组命令登记。

### G1 团队投票

在已开启[团队投票的隔离链](verifiable-records-reference.zh-CN.md#团队透明投票)上使用有余额的账户。以下 Bash 示例使用团队密钥 `team.json`，将账户 ID、链 ID 和网关地址分别设为 `TEAM`、`CHAIN` 和 `URL`。样例配置给号主一票，只允许记录表决结论。规则、动作和证明文件采用规范 CBOR。CLI 使用主签名密钥。分离签名的操作见 G2 小节。提案或否决需要读取成员记录时，传入 `--projection projection.cbor --read-collections references.cbor`。第二个文件是规范 CBOR 数组，按投影依赖槽顺序为每个正式记录键提供一项精确集合引用。同表多槽也须逐项填写。`gov inspect` 的 `grantVeto` 显示存续授权原有的否决守卫。取消时使用最新配置证明。

```bash
rta-cli gov sample-config --ns "self:$TEAM" --out rules.cbor
rta-cli gov install --chain-id "$CHAIN" --url "$URL" --key team.json \
  --ns "self:$TEAM" --instance dao --config rules.cbor --vault-bond 100 --max-gas 200
```

等待终局后，将 `MIN` 设为独立确认的近期可信高度，使用 `validators.json` 固定验证者集合。单机链可用 `--consensus-pk-digest`。将备忘内容的 SHA3-256 摘要以 64 个十六进制字符写入 `MEMO`。其他获准动作使用 `--action action.cbor`。

```bash
curl -fsS "$URL/chain/app/record/self:$TEAM/dao-config/616374697665/proof?format=cbor" -o config.cbor
rta-cli gov propose --ns "self:$TEAM" --instance dao --chain-id "$CHAIN" --url "$URL" \
  --config-proof config.cbor --trusted-pk validators.json --min-height "$MIN" \
  --key team.json --memo-sha3 "$MEMO" --deposit 10 --max-gas 100
```

以 1 号提案为例，提交后重新获取两份证明。若高度或状态根不一致，请重取。检查完整动作和截止时间后，将返回的 `actionDigest` 设为 `ACTION`。备忘摘要与动作摘要不同。

```bash
curl -fsS "$URL/chain/app/record/self:$TEAM/dao-config/616374697665/proof?format=cbor" -o config.cbor
curl -fsS "$URL/chain/app/record/self:$TEAM/dao-proposals/0000000000000001/proof?format=cbor" -o proposal.cbor
gov_flags=(--ns "self:$TEAM" --instance dao --chain-id "$CHAIN" --url "$URL"
  --config-proof config.cbor --proposal-proof proposal.cbor --proposal 1
  --trusted-pk validators.json --min-height "$MIN")
rta-cli gov inspect "${gov_flags[@]}"
```

```bash
rta-cli gov vote "${gov_flags[@]}" --key team.json --expect-action "$ACTION" --choice yes --max-gas 1
```

后续每步都要刷新证明和最低高度。解锁后，使用 `gov execute`，传入相同的证明参数、`--expect-action`、签名密钥和 `--max-gas 5`。解锁前，指定否决人可用 `gov veto` 和 `--max-gas 0`。投票截止且提案已结案后，用 `gov prune --ballot-keys <hex[,hex...]>` 携带上述证明参数，按零手续费清理。原生投票选择 `--role validator` 或 `--role delegator --validator <快照验证者>`。

使用名册时，绑定前先运行 `gov create-roster --instance members --slot 0 --vault-bond 100`。绑定后携带模块配置证明，使用 `gov member --member <id> --member-proof <cbor> --weight <n>` 或 `--remove`。卸载前通过 `gov vault --table ballots --table-proof <collection-proof.cbor> --operation withdraw --amount <空闲额>` 提取空闲 Gas，收取 1 Gas。表证明为 APPC 证明，配置证明对应 `active` 记录。补充余额用 `fund`。最后由团队号主携带新配置证明，运行 `gov uninstall` 并指定 `--max-gas 0`。

### G2 协议操作

在[协议治理网络](verifiable-records-reference.zh-CN.md#协议治理)上使用 `--ns sys:gov --instance core`。从 `/chain/app/record/sys:gov/config/616374697665/proof` 和 `/chain/app/record/sys:gov/proposals/<id_be64_hex>/proof` 获取正式配置及提案证明，按上文 G1 流程核验并检查内容，每次决策都指定审阅过的动作摘要。用 `gov propose --action` 提交规范编码的 `GovernanceAction::System` 并设置对应的 `--deposit`。L1 采用 `gov vote --role validator`，L2 单独使用 `gov vote --role l2 --choice yes` 或 `no`。审查人使用 `gov review --decision endorse` 或 `veto`。执行后用 `gov complete-roster --roster map.cbor` 交割名录，团队实例用 `gov complete-rotation --credentials keys.cbor` 交割新凭证。

专用命令 `gov propose-upgrade --spec upgrade.cbor --deposit 2000` 接受规范编码的升级计划。安全委热修复使用 `--hotfix --deposit 0`。换届可用 `gov propose-committee --slot ica --members roster.json --threshold 9 --source-epoch 4 --deposit 1000`。名单文件采用由 `[节点号, "账户ID"]` 组成的 JSON 数组，或规范 CBOR 映射。授权默认十四天，可用 `--ttl-ms` 缩短。两条命令仍需与 `gov propose` 相同的链、配置证明、信任锚、高度、密钥和费用参数。交割命令也可使用 `complete-dacme-roster --roster` 和 `complete-cred-rotation --creds`。依赖地标的证明可通过 `--landmark record.cbor` 指定单条记录，并独立固定验证者集或 WOTS 根。

应急限制使用 `gov restrict --restriction restriction.cbor` 并指定配置证明、信任锚、主签名密钥及扣费上限。附加 `--projection claims.cbor --nonce N --out tx.cbor` 可在本地保存已签交易，暂不广播。各参与者独立核对链、动作、签名人、费用和序号，固定审阅过的交易摘要。运行 `gov sign-approval --tx tx.cbor --chain-id "$CHAIN" --expect-digest "$DIGEST" --key member.json --out member.sig`。新 ML-DSA 凭证的持有证明使用同样参数运行 `gov sign-pop`，另加从零开始的 `--index`。重复原命令时去掉 `--out`，按投影顺序提供 `--approvals a.sig,b.sig`，或按凭证顺序提供 `--pops first.sig,second.sig`。其他凭证类型可提供完整的 `--witness bundle.cbor`。各设备自行保管密钥。

将 `TARGET` 设为发布计划中的精确平台标识，`BINARY` 指向本地文件。独立更新 `MIN` 以拒绝过旧的证明。下列命令只做核验。

```bash
curl -fsS "$URL/chain/app/record/sys:gov/upgrade-plan/616374697665/proof?format=cbor" -o plan.cbor
rta-cli gov verify-binary --chain-id "$CHAIN" --trusted-pk validators.json \
  --min-height "$MIN" --proof plan.cbor --platform "$TARGET" --binary "$BINARY"
```

### G3 密封投票

在隔离的[密封投票网络](verifiable-records-reference.zh-CN.md#密封投票)中使用前述固定信任锚的证明参数，每一步都要一起刷新证明。`CONFIG` 和 `PROPOSAL` 分别指向配置和提案的 CBOR 证明文件。`ID` 和 `ACTION` 是审阅过的提案号与动作摘要。`PIN` 是本地验证者集，`MIN` 是独立选定的最低高度，`MPK` 是该提案所用主钥经核验的公钥文件。

1. 团队先用 `gov sample-config --sealed` 生成规则再安装，二类和三类提案使用已有协议实例。提案命令增加 `--sealed --master-key-id "$K" --unlock-utc "$END" --slots 64 --reveal-ms 86400000`。扣费上限须覆盖存储、交易费、提案押金及另行预留的 50 Gas。通过 `gov inspect` 核对主钥、精确截止秒、镜像和归档状态键。
2. 按[可验证记录投影格式](api-reference.md#g3-sealed-voting)构造 `mirrors.cbor`，只包含按账户严格递增排列的两项联签声明。在本机准备选票，保护好终端和命令历史。CLI 生成随机盐，保存加密信封和已签交易，此时不广播。
3. 将相同文件分别交给两家镜像运营者。每家独立核对交易摘要、提案、位置及保管期限，使用自己的密钥签收并返回原始签名。CLI 签名前同步落盘并回读校验。各镜像至少保存完整信封至 `retain_until_ms`。巡检时用相同的证明、目录和摘要参数运行 `gov audit-mirror`，只读检查副本。单次本地巡检失败时应修复副本并收集证据。
4. 按投影顺序附上两份签名，原样提交已准备的交易。截止后，以 CBOR 获取同一终局根的 `/chain/state/proof/$ARCHIVE_KEY`。若归档不存在，提案人运行 `gov request-pulse`。等待确认归档后，任何账户都可用正式选票证明和原密文提交揭晓。刷新证明，在揭晓结束时执行 `gov execute`，存在时间锁时须在解锁后再次执行。

以下 Bash 示例以 L1 验证者为例。`NONCE` 为其下一笔交易序号，`DIGEST` 是独立核验过的选票交易摘要。各镜像分别使用自己的目录和密钥。

```bash
trust=(--chain-id "$CHAIN" --trusted-pk "$PIN" --min-height "$MIN" --proposal-proof "$PROPOSAL")
proposal=(--ns sys:gov --instance core --config-proof "$CONFIG" --proposal "$ID" --expect-action "$ACTION")
rta-cli gov vote "${trust[@]}" "${proposal[@]}" --sealed --role validator --choice yes \
  --projection mirrors.cbor --mpk "$MPK" --ciphertext vote-envelope.cbor --out vote.cbor \
  --key voter.json --nonce "$NONCE" --max-gas 1

prepared=(--tx vote.cbor --expect-digest "$DIGEST")
rta-cli gov sign-approval "${trust[@]}" "${prepared[@]}" --key mirror.json \
  --mirror-dir "$STORE" --ciphertext vote-envelope.cbor --out mirror.sig
rta-cli gov audit-mirror "${trust[@]}" "${prepared[@]}" --mirror-dir "$STORE"
rta-cli gov submit-sealed "${trust[@]}" "${prepared[@]}" --url "$URL" --approvals first.sig,second.sig

rta-cli gov request-pulse "${trust[@]}" "${proposal[@]}" --url "$URL" --key proposer.json \
  --archive-proof absence.cbor --max-gas 50
rta-cli gov reveal "${trust[@]}" "${proposal[@]}" --url "$URL" --key relay.json --max-gas 0 \
  --voter "$VOTER" --role validator --ballot-proof ballot.cbor --archive-proof inclusion.cbor \
  --auto-decrypt-from-beacon --mpk "$MPK" --ciphertext vote-envelope.cbor
```

### 核验门限订单状态

使用 `rta-cli threshold order --file order.json --url URL`（或 `--format cbor` 搭配 `--cbor-file order.cbor`）提交签名订单。CLI 在联系网关前检查所有参数。提交命令接受一个订单文件和一个可选 URL。请在 `threshold status` 中使用 `--aggregate-out`、`--delivery-out` 和核验参数。

用 `rta-cli threshold status --call-id 1 --url URL --chain-id CHAIN --validator-keys keys.json` 核验指定高度的包含证明。固定本地信任的验证者公钥列表（JSON 或 CBOR），零依赖 `rta-cli` 直接在进程内离线核验终局证明（`Landmark`、`Stark` 或 `Mldsa65`）与 QMDB 状态证明，无需额外部署 `rta-validator`。省略密钥列表时输出标明未核验。历史证明不能证明状态仍是最新。部署验证者通过 `RTA_VALIDATOR_SEED` 传入种子。`--key-seed` 只供 `--dev` 使用。

### 测试组织证书

在已显式启用的隔离链上，RA 用 `rta-cli ov-ev create-claims` 建表，再以 `claim-prepare` 准备待联署文件。企业用 `claim-inspect` 核对声明和交易 ID，通过 `claim-cosign` 联署。提交并终局后，以同一头的组织和准入证明运行 `claim-verify`。最后用 `request-cert` 提交 CSR 对应的签名订单，签名的费用上限默认取下一区块的实时报价，拥堵时可用 `--max-gas` 接受更高价格。详见[命令示例](../crates/rta-cli/README.md#organization-test-orders)和[授权要求](verifiable-records-reference.zh-CN.md#组织认证与证书签发)。

### 测试链上的 PQ-Auth

运行 `rta-cli pq-auth vectors`，和[浏览器](../sdks/ts/README.md)、[Swift](../sdks/swift/README.md)、[Rust](../sdks/rust/README.md) SDK 比对公开向量。不要向命令传入私密种子。接入前先固定门户配置并验证正式发布。预留押金以及每份根载荷或独立站点的提取费用。另行备份链下密文。提前配置[PQ-Auth](verifiable-records-reference.zh-CN.md#pq-auth-设备登录与恢复)守护方式和站点换绑策略。发现意外的换钥申请时，核对终局申请 ID 并在 48 小时内否决。

### 多主钥与 Simplex `PQ-TKD` 提取

申请[可验证记录条件派生](verifiable-records-reference.zh-CN.md#条件密钥派生)时，先用 `tkd verify-key --app-use encrypt` 核验目录和活跃主钥，将 `--out` 与 `--record-out` 保存到不同文件。加密时指定 `--chain-id --mpk --master-record --envelope --scope-app` 及各自参数。提取时以 `--app-use extract` 和原主钥标识重新核验，再用 `tkd request-key --app-envelope <file> --app-read-deps <hex,...>` 提交，按守卫的槽位顺序填写正式状态键。无依赖时省略列表。

用 `threshold status --delivery-out delivery.json`（或 `--format cbor` 下的 `delivery.cbor`）保存已核验的交付证明。换届后，`tkd recover-key --delivery delivery.json` 直接在 `rta-cli` 进程内按回执里的执行届次离线核验并恢复。两步都要提供 `--validator-keys`、`--chain-id` 和 `--call-id`。精确秒 UTC 加密也应传入 `--master-record`，以便在写盘前检查有效范围。

使用加密时的原始认证主公钥。对私密作用域，妥善保存 `tkd keygen-tpk` 生成的传输私钥，只提交对应公钥。启用相应策略后，也可先用 `tkd register-tpk --key <f> --tpk <tpk.cbor> [--periods 1..12]`（每期 30 天）把公钥登记上链。交易终局后，以输出的句柄 `--tpk-id <hex>` 发起提取（单机 `extract-key` 和 `derive` 还需结构化作用域及对应的 `--tsk <tsk.cbor>`）。`tkd reserve-use --key <f> --master-key-id <hex> [--periods 1..36] [--from-recovery]` 为该主钥下的下一次私密提取预留一个含 5 次尝试的槽位，限额见 [API 参考](api-reference.md)。

在 Simplex 上，`POST /pki/tkd/derive` 同时接受 **JSON**（`rta-cli tkd request-key` 的默认格式）与规范 **CBOR**（`--format cbor`）。独立服务器接受创世主钥的 ACME JWS 请求，尚未建立注册目录时会返回目录排除证明。公共 UTC 时间锁使用 `--scope-timelock-utc` 和 `--public-tpk`。交付后，`timelock-decrypt` 按信封中的主钥和 UTC 秒获取公开密钥。详见 [PQ-TKD 完整命令与证明校验](pq-tkd.zh-CN.md) 与 [门限协议 21](threshold-protocol-21.zh-CN.md#issuer-driver) 中的驱动进程参数（`--issuer-jobs`、`tx replenish-tkd`）。

驱动器收到提交受理回执时，交易可能尚未终局。交接期间提取可能暂时延迟。请保留原始主钥标识，重试前先检查订单终局状态。运营方请参阅[恢复与托管说明](threshold-protocol-21.zh-CN.md)。
