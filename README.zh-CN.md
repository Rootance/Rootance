<picture>
  <source media="(prefers-color-scheme: dark)" srcset="brand/logo-mark.svg">
  <img align="right" src="brand/logo-mark-light.svg" alt="" width="72">
</picture>

# QuantumTrust Network

[English](README.md) · [官网](https://quantumtrust.network) · [快速开始](#快速开始) · [白皮书](docs/whitepaper.zh-CN.md) · [用户指南](docs/user-guide.zh-CN.md) · [API 参考](docs/api-reference.md)

**QuantumTrust Network（QTN）** 是用 Rust 实现的开源区块链原型，提供后量子证书签发和门限密钥派生服务。在多机架构中，不同运营方分别保管密钥份额。区块链记录请求、授权和执行回执，客户端可以独立核验每笔操作。

例如，部署工具可以在服务器上线前，先为它的域名加密一份初始化凭据。运维方证明域名控制权后，委员会成员分别向接收方发送加密的密钥份额。接收方在本地恢复密钥，之后就能离线解密。

> [!WARNING]
> QTN 仍处于公开测试网启动前的开发阶段。独立密码学审计、认证硬件安全模块（HSM）托管和浏览器根证书收录均未完成。请勿用于生产环境 TLS、真实资金或敏感数据。

## 可以用 QTN 做什么

| 任务 | 工作方式 |
| --- | --- |
| [自动签发证书](docs/user-guide.zh-CN.md#4-acme-v2-证书自动化指南) | 通过 ACME v2 申请 X.509 证书。Track A 仅用于 TLS 服务端，Track B 支持双向 TLS 和智能体身份。签发费已包含吊销费用，吊销时收取 **0 Gas**。 |
| [验证默克尔树证书（MTC）](docs/merkle-tree-certificates.zh-CN.md) | 根据多方共签的检查点或已信任的地标（Landmark），验证证书是否收录在日志中。验证材料可导出，供离线核验。 |
| [按身份加密](docs/pq-vetkd.zh-CN.md) | 发送方使用主公钥离线加密。PQ-vetKD 根据账户或已验证身份，确定谁有权提取解密密钥。 |
| [节点运行人能偷走主密钥吗？（通俗科普）](docs/master-key-custody-explained.zh-CN.md) | 零密码学门槛讲透无庄家门限托管、签名节点 4 层隔离存储、主动跨届重分享、6 种内鬼/黑客攻防场景与诚实安全边界。 |
| [PQ-vetKD 密码工程研究](docs/research/pq-vetkd/paper.zh-CN.md) · [论文 PDF](docs/research/pq-vetkd/paper.zh-CN.pdf) | 复算诚实解密向量，核查跨届交付、专用信标结算，以及离线加解密、WAL 重开和槽位回收的实测成本。附有存储故障下的 worker 换届、补池回归，以及 CRLF 检出下的 PDF 附件校验。 |
| [使用可信时间与随机数](docs/trusted-time-and-randomness-beacon.zh-CN.md) | 为文件摘要加盖时间戳，指定允许公开解密的 UTC 时间，或核验随机信标。 |
| [核验账本状态](docs/merkle-tree-blocks.zh-CN.md) | 轻客户端可以对照已终局的区块核验记录。借助默克尔树区块（MTB），客户端还能根据缓存的地标验证历史区块头。 |

## 快速开始

**给 `README.md` 加盖时间戳，再离线验证。** 需要 macOS 或 Linux、稳定版 Rust 工具链（含 Cargo）和 `curl`。在仓库根目录打开两个终端。

**1. 在终端 1 启动模拟器。** 这里只编译模拟器和命令行工具。模拟器从同一个本地种子派生密钥，状态保存在内存中。开启 `--dev` 时请仅监听本机回环地址。

```bash
export CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2
cargo build --locked --profile ci -p qtn-core -p qtn-cli --bins
./target/ci/qtn-core --serve --dev-single-host-direct-sign --dev --bind 127.0.0.1:18880
```

**2. 看到 `Listen URL` 后，切换到终端 2。** 先保存本地共识公钥摘要，再申请时间戳。命令行工具会注册测试账户，从开发网赠送的额度中支付 1 Gas，把文件的 SHA3-256 摘要写入区块。文件内容留在本机。

```bash
demo=$(mktemp -d)
curl -fsS http://127.0.0.1:18880/chain/status -o "$demo/devnet.json"
./target/ci/qtn-cli keygen --alg mldsa65 --out "$demo/key.json"
./target/ci/qtn-cli beacon tsa --key "$demo/key.json" --file README.md > "$demo/token.json"
```

**3. 在终端 1 按 Ctrl+C 停止节点。** 回到终端 2，使用原文件和保存的共识公钥摘要验证时间戳凭证。

```bash
./target/ci/qtn-cli verify timestamp-token --file README.md \
  --token "$demo/token.json" --trusted-pk "$demo/devnet.json"
```

验证成功时会看到 `"status": "VALID"` 和 `"consensusKeyPinned": true`。`anchoredTimestampUnixMs` 是首次记录该摘要的区块时间。把 `--file` 的值换成 `Cargo.toml` 再试一次，验证器就会拒绝这份不匹配的文件。

演示中信任的是你刚启动的本地模拟器。连接远端网络时，应通过独立渠道获取共识公钥或验证者名单。具体步骤见[轻客户端账户证明](docs/user-guide.zh-CN.md#54-轻客户端账户证明)。

## 多机网络如何处理请求

1. **验证者确认授权。** 网关转发已签名的请求。按参考配置，Simplex 共识需要 64 名验证者中至少 43 名同意，才能最终确认区块。
2. **持份者协作签名或派生密钥。** 每位持份者独立核验链上已确认的授权。根 CA 的签名门限为 16 选 11，签发 CA 和密钥派生委员会的门限均为 13 选 9。[门限签名](docs/threshold-mldsa65.zh-CN.md)生成标准的 ML-DSA-65 签名。 [实现研究与测量](docs/research/threshold-mldsa65/README.md)记录了签名开销与协议边界。
3. **客户端核验结果。** 账本记录执行结果。客户端使用已信任的网络公钥核验回执和证明。验证证书时，还需检查当前吊销状态。

运营方质押 QTN 以维护网络安全。用户销毁 QTN 铸造 Gas，用于支付服务费用。Gas 只能转让一次，无法兑换回 QTN。

准备部署时，先阅读[多节点架构](docs/multi-node-architecture-rfc.zh-CN.md)和[签名进程配置](docs/threshold-protocol-21.zh-CN.md#issuer-driver)。遇到不兼容的开发版本时，请使用全新的存储分区。每个密钥库必须与自己的日志配套使用。委员会须通过自测，待链上最终确认结果后才能处理请求。完整的跨主机验收尚未完成。

临时信标驱动器采用联合托管。建批须通过本地管道连接全体成员，收齐接收回执和掩码校验回执。随后清单签名和揭示只需达到门限。主钥交接需要两届委员会背书和逐钥公开自检。MP12 建钥和补池在离线阶段验证掩码开口证明。部署前请先阅读[离线 MPC 的合谋上限与份额校验限制](docs/pq-vetkd.zh-CN.md)。

## 仓库导航

| Rust 包 | 职责 | 相关文档 |
| --- | --- | --- |
| [`qtn-core`](crates/qtn-core/README.md) | 账本、账户规则、证书服务与本地模拟器 | [协议与 Gas 经济模型](docs/blueprint.zh-CN.md) · [治理与权责](docs/governance-and-roles.zh-CN.md) · [分源质押](docs/qvsp-reference.zh-CN.md#分源质押) · [既有账本迁移](docs/user-guide.zh-CN.md#既有账本的-g0-迁移) · [团队投票](docs/qvsp-reference.zh-CN.md#团队透明投票) · [协议治理](docs/qvsp-reference.zh-CN.md#协议治理) · [密封投票](docs/qvsp-reference.zh-CN.md#密封投票) |
| [`qtn-qvsp-client`](sdks/rust/README.md) | 发布并验证应用记录 | [在 QTN 上开发应用](docs/qvsp.zh-CN.md) · [可运行的示例](sdks/rust/examples/release_digest.rs) · [协议参考](docs/qvsp-reference.zh-CN.md) |
| [`qtn-cli`](crates/qtn-cli/README.md) | 密钥管理、交易提交与离线验证 | [账户标识](docs/account-id-design.zh-CN.md) · [命令行手册](docs/user-guide.zh-CN.md#6-qtn-cli-命令行与-passkey-账户手册) |
| [`qtn-node`](crates/qtn-node/README.md) | 验证者 `qtn-validator`、签名者 `qtn-signer` 和网关 `qtn-gateway` | [存储与恢复](docs/storage-architecture-rfc.zh-CN.md) |
| [`qtn-mpc`](crates/qtn-mpc/README.md) | 分布式密钥生成、签名和份额重分配 | [门限协议](docs/threshold-protocol-21.zh-CN.md) |
| [`qtn-zk`](crates/qtn-zk/README.md) | 争议处理、份额重分配和终局性验证所需的 STARK 证明 | [证明系统设计](docs/multi-node-architecture-rfc.zh-CN.md#23-统一-plonky3-零知识子系统cratesqtn-zk) |

在本地开发时，依次执行以下命令。[轻量验收](docs/threshold-protocol-21.zh-CN.md#轻量验收)需要 Python 3，覆盖签名、重启恢复和密钥派生等流程。完整集群测试请在专用机器上运行。

```bash
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo check --workspace --all-targets
python3 -B scripts/accept_threshold_light.py
```

[Apache-2.0 许可证](LICENSE) · [官网源码](apps/web/README.md) · [品牌资源](brand/README.md)
