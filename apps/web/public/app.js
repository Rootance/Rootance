/* Rootance · local-only interactions, no runtime dependencies or inline script. */
(() => {
  'use strict';

  const page = document.body.dataset.page;
  const CAA_HOST = 'rootance.org';
  const DOCS_BASE = 'https://github.com/Rootance/rootance/blob/main/docs';

  const I18N = {
    "en": {
      "arch.a": "Public HTTPS",
      "arch.aDesc": "Test RFC 8555 ACME v2 issuance, IETF PLANTS MTC proofs, and renewal with a local root. Public browser trust requires separate hardware audits and root program approval.",
      "arch.aLink": "Browser roadmap",
      "arch.aTag": "Track A · Public trust not yet available",
      "arch.agent": "Verifiable app state",
      "arch.b": "Apps and AI agents",
      "arch.bDesc": "Apps pin the Rootance trust anchor directly to verify service credentials, agent identities, confidential keys, and timestamps.",
      "arch.bTag": "Track B · Test on Devnet",
      "arch.caption": "The application root (left, gold) and the browser root (right, silver) share a verifiable ledger while enforcing isolated trust policies.",
      "arch.diagram": "Compare the two trust roots",
      "arch.keys": "Identity key derivation",
      "arch.mtc": "Merkle Tree Certificates",
      "arch.time": "Trusted time & timelocks",
      "arch.title": "Two paths to trust",
      "aria.home": "Rootance Home",
      "aria.lang": "Language",
      "aria.primaryNav": "Primary",
      "aria.quorumGrid": "16 independent root signer shares",
      "aria.quorumPlate": "Root signing simulation",
      "aria.raceScale": "Active certificates on network",
      "aria.smtChart": "Inclusion proof byte sizes from 158 bytes at 2-3 certificates to 960 bytes at 100 million certificates",
      "btn.copied": "Copied",
      "btn.copy": "Copy",
      "btn.copyFail": "Copy failed",
      "caa.description": "Preview a Rootance CAA record for your test domain locally before editing DNS.",
      "caa.hint": "Keep authorizations for your existing CAs when testing. Listing only rootance.org can prevent your current CA from renewing certificates. Rootance is currently in pre-testnet development.",
      "caa.invalid": "Enter a valid DNS name such as example.com. Use the checkbox for wildcards.",
      "caa.label": "Test domain",
      "caa.recordLabel": "CAA record · re-verified within 8 h of ACME finalize",
      "caa.standards": "IMPLEMENTED STANDARDS",
      "caa.title": "DNS CAA generator · Rootance",
      "caa.wild": "Wildcard (issuewild)",
      "cap.caption": "Core cryptographic services",
      "cap.custody": "Master key custody",
      "cap.custodyVal": "Dealerless MPC · Proactive reshare",
      "cap.mtc": "Merkle Tree Certificates",
      "cap.mtcVal": "IETF PLANTS · < 1 KB offline proof",
      "cap.service": "Capability",
      "cap.spec": "Cryptographic design",
      "cap.time": "Trusted time & timelocks",
      "cap.timeVal": "< 1 KB PQ TSA · Public UTC tlock",
      "cap.vetkd": "Identity key derivation",
      "cap.vetkdVal": "Offline Module-MP12 PQ-vetKD",
      "cap.x509": "Threshold X.509 & ACME v2",
      "cap.x509Val": "11/16 Root · 9/13 ICA (ML-DSA-65)",
      "copy.ctxCaa": " DNS CAA record",
      "crypto.auditSummary": "Cryptography and proof details",
      "crypto.btnEs": "Legacy ES256",
      "crypto.btnMl": "ML-DSA-65 + pq_lock",
      "crypto.lockEngaged": "Locked (pq_lock = true)! Now try clicking “Legacy ES256” to test a downgrade attack.",
      "crypto.lockIdle": "Enable pq_lock, then try an ES256 signature.",
      "crypto.lockPolicy": "Account policy",
      "crypto.lockRejected": "Blocked: legacy ES256 signature permanently rejected across all paths.",
      "crypto.lockReset": "Reset demo",
      "crypto.modeDual": "TRANSITION MODE",
      "crypto.modeLocked": "PQ-LOCKED",
      "crypto.p1": "11-of-16 Root & 9-of-13 ICA; dealerless Profile P2 active MPC with 128 B fixed-frame WAL tombstones.",
      "crypto.p2": "Multi-host ML-DSA-65 BFT finality with height-8 Merkle Tree Blocks (MTB) and 30-slot Plonky3 STARK landmarks.",
      "crypto.p3": "~30 μs offline FO-IBE encryption with RLWE-2048 blinded extraction and MPK-invariant resharing.",
      "crypto.p4": "58-query Proven Johnson-Bound Plonky3 STARKs for accountable slashing, resharing, and finality proofs.",
      "crypto.paramsDesc": "Finalized blocks commit domain-separated state and transparency roots. Bit-security figures below are internal Core-SVP estimates pending external audit:",
      "crypto.paramsTitle": "Auditable Lattice Parameters & Verifiable State Commitments",
      "crypto.revActive": "CERT ACTIVE",
      "crypto.revBtn": "Simulate revocation",
      "crypto.revComplete": "✓ Revoked in 1 block & CRL/ARI pushed",
      "crypto.revDoneBadge": "REVOKED · PRIORITY",
      "crypto.revIdle": "Ready · never blocked by congestion",
      "crypto.revResetBtn": "Reset drill",
      "crypto.revRunning": "Executing priority emergency revocation…",
      "crypto.revStep1": "1. Priority revoke request",
      "crypto.revStep2": "2. Exempt from rate limit",
      "crypto.revStep3": "3. Sealed + CRL/ARI pushed",
      "crypto.revWallet": "CHANNEL: EMERGENCY PRIORITY · RATE-LIMIT EXEMPT",
      "crypto.smtAxis": "ACTIVE CERTIFICATES (LOG SCALE)",
      "crypto.smtDesc": "Example sizes for inclusion proofs across active certificate scales.",
      "crypto.smtTitle": "Logarithmic Merkle Proof Scaling (158 B → 960 B)",
      "cta.quickstart": "Run locally",
      "cta.whitepaper": "Read the whitepaper",
      "foot.acct": "AccountId Spec",
      "foot.api": "API Reference",
      "foot.blueprint": "Blueprint",
      "foot.brand": "Brand Kit",
      "foot.custody": "Key Custody Guide",
      "foot.docs": "Documentation",
      "foot.github": "GitHub",
      "foot.gov": "Governance",
      "foot.guide": "User Guide",
      "foot.project": "Project",
      "foot.tools": "Developer tools",
      "foot.whitepaper": "Whitepaper",
      "hero.line1": "Trust a quorum,",
      "hero.line2": "not a key vault.",
      "hero.run": "Run locally",
      "hero.skip": "Skip the signing demo",
      "hero.stage": "Pre-Testnet Prototype · Testing only",
      "hero.sub": "Building a decentralized root of trust for the digital world. Rootance delivers open-source post-quantum threshold PKI, Merkle Tree Certificates, and verifiable key derivation—requiring at least 11 of 16 independent nodes to sign with the root key.",
      "home.description": "Building a decentralized root of trust for the digital world. Open-source post-quantum threshold PKI, Merkle Tree Certificates, and verifiable key derivation.",
      "home.title": "Rootance · Decentralized Post-Quantum Root of Trust",
      "motion.pause": "Pause animation",
      "motion.play": "Play animation",
      "nav.close": "Close",
      "nav.menu": "Menu",
      "nav.roadmap": "Roadmap",
      "nav.scenarios": "Use cases",
      "nav.security": "Security",
      "nav.why": "Overview",
      "qs.build": "Build the simulator and CLI",
      "qs.checkHelp": "Bounded-memory verification from the repository root for 16 GB developer machines.",
      "qs.cli": "Anchor a post-quantum timestamp",
      "qs.keep": "In terminal 1, bind strictly to 127.0.0.1:18880 with isolated local development keys.",
      "qs.keys": "In terminal 2, generate an ML-DSA-65 keypair and anchor the SHA3-256 digest of README.md into a finalized block. The file stays local.",
      "qs.lead": "Use stable Rust, curl, and two terminals to stamp a file with a post-quantum timestamp and verify it offline.",
      "qs.node": "Start the local devnet",
      "qs.other": "Workspace checks and protocol acceptance",
      "qs.proof": "Verify the timestamp offline",
      "qs.title": "Run a local devnet",
      "qs.valid": "Even after stopping the node in terminal 1, offline verification confirms VALID against the pinned consensus key digest.",
      "quorum.drop": "Drop one more node",
      "quorum.hint": "Toggle any node to simulate an outage. Use the arrow keys to move between nodes.",
      "quorum.ok": "Demo · {n}/16 online · Signing",
      "quorum.reset": "Reset to 11/16",
      "quorum.share": "Signer ({r},{c})",
      "quorum.unmet": "Demo · {n}/16 online · Halted",
      "race.iw10": "IW10 (10 pkts)",
      "race.legacyDone": "Chain delivered in 14 packets",
      "race.legacyName": "Traditional Post-Quantum X.509 Chain (Leaf + Intermediate + SCTs)",
      "race.legacyStat": "~20,000 B · ~14 TCP packets",
      "race.legacyWarn": "Above the assumed initial window of ten packets",
      "race.play": "Run simulation",
      "race.qtnDone": "Proof delivered in one packet",
      "race.qtnName": "Rootance Merkle Tree Certificate (MTC Inclusion Proof)",
      "race.qtnOk": "Proof alone fits in one packet in this model",
      "race.qtnStat": "{bytes} B · 1 single packet ({pct} smaller)",
      "race.ready": "Ready to simulate",
      "race.replay": "Replay",
      "race.scale100m": "100M certs",
      "race.scale1k": "1K certs",
      "race.scale1m": "1M certs",
      "race.srDone": "Simulation complete: Rootance MTC finished in 1 packet ({bytes} bytes), while traditional post-quantum X.509 required 14 packets and an extra round-trip.",
      "race.stalled": "Stalled at TCP window (waiting for RTT 2)…",
      "race.sub": "Compare a sample post-quantum X.509 chain with a Rootance MTC inclusion proof at three scales. Estimates exclude other TLS handshake fields and network variance.",
      "race.title": "Handshake payload simulation",
      "road.browser": "Browser trust and Chrome policy",
      "road.browserDesc": "Track A currently runs in software for testing. Certified FIPS 140-3 Level 3 HSM custody, qualified key-ceremony audits, and Chrome CQRS Mirror-to-CA onboarding remain pending.",
      "road.cqrpPolicy": "Chrome Quantum-resistant Root Program Policy (MTC)",
      "road.day": "1 day remaining",
      "road.days": "{n} days remaining",
      "road.deadline": "15 March 2027 · Chrome P-256 & automation milestone",
      "road.next": "Before public production",
      "road.nextDesc": "Independent cryptographic and consensus audits, multi-vantage MPIC validation, and certified HSM ceremonies remain required.",
      "road.notice": "Pre-testnet prototype for development and protocol evaluation only. Do not use for production TLS keys or sensitive secrets.",
      "road.policy": "Chrome Root Program Policy",
      "road.policyNote": "This policy milestone applies to CAs in the Chrome Root Store. Rootance has no scheduled inclusion date.",
      "road.ready": "Available in repository",
      "road.readyDesc": "Verify ACME v2, Merkle Tree Certificates, offline Module-MP12 PQ-vetKD, trusted timestamps, and multi-host Simplex BFT locally.",
      "road.title": "Network status",
      "safe.ledger": "Replay public issuance records",
      "safe.ledgerDesc": "Issuance, key rotation, and revocation are sealed in finalized blocks. Any verifier can replay operations and audit the state commitments.",
      "safe.lock": "Prevent a downgrade with pq_lock",
      "safe.lockDesc": "After adding an ML-DSA-65 credential, enable pq_lock to permanently reject classical account signatures. Try it below.",
      "safe.revoke": "Priority emergency certificate revocation",
      "safe.revokeDesc": "Emergency revocations bypass congestion limits and require no account balance, immediately updating CRL and ARI status.",
      "safe.title": "Security and verification",
      "skip": "Skip to content",
      "tool.caa": "DNS CAA generator",
      "tool.caaIntro": "Enter a test domain to preview its DNS record locally. This tool never sends the domain to a server or changes DNS.",
      "tool.guide": "Domain setup guide",
      "tool.home": "Back to Rootance",
      "why.compact": "Sub-kilobyte MTC proofs",
      "why.compactDesc": "Tiled Merkle Tree Certificates let clients verify inclusion offline in microseconds—about 960 B even at 100M active certificates.",
      "why.more": "Explore signing thresholds and proof sizes",
      "why.params": "The root committee requires 11 of 16 members. The issuing CA and key-derivation committees require 9 of 13. Block finality uses a separate 43-of-64 quorum with monotonic two-second wall slots.",
      "why.pq": "Post-quantum signatures",
      "why.pqDesc": "Root, issuing CA and subscriber certificates use ML-DSA-65, the lattice signature algorithm standardized in FIPS 204.",
      "why.shared": "Threshold root custody",
      "why.sharedDesc": "Independent signers co-authorize every signature without assembling the root private key in a single vault.",
      "why.title": "Why Rootance"
    },
    "zh": {
      "arch.a": "公共浏览器与 HTTPS",
      "arch.aDesc": "用本地根测试 RFC 8555 ACME v2 自动签发、IETF PLANTS 默克尔树证书与续期。公共浏览器内置信任仍需独立硬件审计与根计划准入。",
      "arch.aLink": "浏览器入根路线",
      "arch.aTag": "Track A · 尚未进入公共浏览器根库",
      "arch.agent": "可验证应用状态 (QVSP)",
      "arch.b": "应用与 AI 智能体",
      "arch.bDesc": "应用可直接锚定 Rootance 信任根，离线核验服务证书、AI 智能体身份、机密派生密钥与可信时间戳。",
      "arch.bTag": "Track B · 本地开发网可验证",
      "arch.caption": "应用原生根（左，金色）与浏览器公共根（右，银色）共享底层可验证账本，各自严格执行隔离的信任策略。",
      "arch.diagram": "查看双轨信任根结构",
      "arch.keys": "按身份密钥派生",
      "arch.mtc": "默克尔树证书 (MTC)",
      "arch.time": "可信时间与时间锁",
      "arch.title": "双轨信任路径",
      "aria.home": "Rootance 首页",
      "aria.lang": "语言切换",
      "aria.primaryNav": "主导航",
      "aria.quorumGrid": "16 个独立根签名节点分片",
      "aria.quorumPlate": "根密钥门限签名模拟",
      "aria.raceScale": "全网活跃证书规模",
      "aria.smtChart": "包含证明体积：2-3 张证书为 158 字节，1 亿张证书为 960 字节",
      "btn.copied": "已复制",
      "btn.copy": "复制",
      "btn.copyFail": "复制失败",
      "caa.description": "在本地预览测试域名的 Rootance CAA 记录。修改 DNS 前请核对现有 CA 授权。",
      "caa.hint": "测试期间请保留现有 CA 的授权。仅配置 rootance.org 可能导致当前生产 CA 无法自动续期。Rootance 当前处于公开测试网启动前的开发阶段。",
      "caa.invalid": "请输入有效的域名，例如 example.com。通配符请勾选复选框。",
      "caa.label": "测试域名",
      "caa.recordLabel": "CAA 资源记录 · ACME 签发完成前 8 小时内强制复核",
      "caa.standards": "已实现的国际密码与 PKI 标准",
      "caa.title": "DNS CAA 记录生成器 · Rootance",
      "caa.wild": "通配符域名 (issuewild)",
      "cap.caption": "核心密码学能力",
      "cap.custody": "无庄家门限主密钥托管",
      "cap.custodyVal": "抗恶意无发牌方 MPC · 跨届主动重分享",
      "cap.mtc": "默克尔树证书 (MTC)",
      "cap.mtcVal": "IETF PLANTS · < 1 KB 微秒级离线验签",
      "cap.service": "核心能力",
      "cap.spec": "密码学架构规格",
      "cap.time": "可信时间与时间锁",
      "cap.timeVal": "< 1 KB 抗量子时间戳 · UTC 公开时间锁",
      "cap.vetkd": "按身份机密密钥派生",
      "cap.vetkdVal": "离线 Module-MP12 PQ-vetKD",
      "cap.x509": "门限 X.509 与 ACME v2",
      "cap.x509Val": "11/16 根 · 9/13 签发 CA (ML-DSA-65)",
      "copy.ctxCaa": " DNS CAA 记录",
      "crypto.auditSummary": "密码学参数与证明规格",
      "crypto.btnEs": "传统 ES256 签名",
      "crypto.btnMl": "ML-DSA-65 + 开启 pq_lock",
      "crypto.lockEngaged": "已锁定 (pq_lock = true)！现在试着点击左侧「传统 ES256 签名」模拟降级攻击。",
      "crypto.lockIdle": "先开启 pq_lock，再尝试 ES256 签名。",
      "crypto.lockPolicy": "账户签名策略",
      "crypto.lockRejected": "拦截成功：所有状态变更路径已永久拒绝传统 ES256 签名。",
      "crypto.lockReset": "重置演示",
      "crypto.modeDual": "平滑过渡兼容态",
      "crypto.modeLocked": "已永久锁定抗量子",
      "crypto.p1": "根 11-of-16 / 签发 CA 9-of-13；无发牌方抗恶意 Profile P2 MPC 与 128 B 定长 WAL 墓碑日志。",
      "crypto.p2": "多主机 ML-DSA-65 BFT 终局，配合高度 8 默克尔树区块 (MTB) 与 30 时隙 Plonky3 STARK 地标。",
      "crypto.p3": "约 30 μs 离线 FO-IBE 加密，结合 RLWE-2048 盲化提取与主公钥不变跨届重分享。",
      "crypto.p4": "58 次查询 Proven Johnson-Bound Plonky3 STARK 证明，支撑作恶归因、份额重分配与终局轻客户端校验。",
      "crypto.paramsDesc": "每个终局区块提交域分离的状态根与透明日志承诺。以下比特安全度为内部 Core-SVP 估算值，待第三方密码学审计：",
      "crypto.paramsTitle": "公开可审计格密码参数与可验证状态承诺",
      "crypto.revActive": "证书生效中",
      "crypto.revBtn": "模拟紧急吊销",
      "crypto.revComplete": "✓ 已在单区块内完成吊销并推送 CRL/ARI",
      "crypto.revDoneBadge": "已紧急吊销 · 优先通道",
      "crypto.revIdle": "就绪 · 绝不受队列拥堵阻碍",
      "crypto.revResetBtn": "重置演练",
      "crypto.revRunning": "正在通过优先通道执行紧急吊销…",
      "crypto.revStep1": "1. 发起紧急吊销",
      "crypto.revStep2": "2. 豁免拥堵限流",
      "crypto.revStep3": "3. 入块并推送 CRL/ARI",
      "crypto.revWallet": "通道状态：紧急吊销优先队列 · 豁免拥堵限流",
      "crypto.smtAxis": "全网同时活跃证书规模（对数刻度）",
      "crypto.smtDesc": "不同活跃证书规模下的路径压缩包含证明体积示例。",
      "crypto.smtTitle": "默克尔包含证明体积对数增长曲线（158 B → 960 B）",
      "cta.quickstart": "本地快速体验",
      "cta.whitepaper": "阅读白皮书",
      "foot.acct": "AccountId 规范",
      "foot.api": "API 参考",
      "foot.blueprint": "协议蓝图",
      "foot.brand": "品牌资产",
      "foot.custody": "主密钥托管科普",
      "foot.docs": "技术文档",
      "foot.github": "GitHub 仓库",
      "foot.gov": "治理与权责",
      "foot.guide": "用户指南",
      "foot.project": "项目",
      "foot.tools": "开发者工具",
      "foot.whitepaper": "白皮书",
      "hero.line1": "信任交给门限，",
      "hero.line2": "而非单点密钥库。",
      "hero.run": "本地快速体验",
      "hero.skip": "跳过根签名演示",
      "hero.stage": "测试网前开发原型 · 仅供验证评估",
      "hero.sub": "为数字世界构建去中心化信任根网络。Rootance 提供开源的后量子门限 PKI、默克尔树证书与可验证密钥派生——根密钥须满 16 个独立节点中的至少 11 方达成一致方可签发。",
      "home.description": "为数字世界构建去中心化信任根网络。开源后量子门限 PKI、默克尔树证书（MTC）与可验证机密密钥派生。",
      "home.title": "Rootance · 去中心化后量子信任根网络",
      "motion.pause": "暂停动画",
      "motion.play": "播放动画",
      "nav.close": "关闭",
      "nav.menu": "菜单",
      "nav.roadmap": "演进状态",
      "nav.scenarios": "应用场景",
      "nav.security": "安全验证",
      "nav.why": "核心架构",
      "qs.build": "编译本地模拟器与 CLI",
      "qs.checkHelp": "面向 16 GB 内存开发机的有界并发工作区校验与轻量门限验收。",
      "qs.cli": "生成抗量子密钥并加盖可信时间戳",
      "qs.keep": "在终端一启动本地节点并严格绑定 127.0.0.1:18880 回环地址（仅使用隔离测试密钥）。",
      "qs.keys": "在终端二生成 ML-DSA-65 密钥，并将本地 README.md 的 SHA3-256 摘要锚定至终局区块（原文件留在本机）。",
      "qs.lead": "只需稳定版 Rust 工具链、curl 与两个终端，即可体验抗量子时间戳签发与离线核验。",
      "qs.node": "启动本地开发网",
      "qs.other": "工作区编译检查与轻量门限协议验收",
      "qs.proof": "离线核验时间戳凭证",
      "qs.title": "本地快速体验",
      "qs.valid": "即使停止终端一的节点进程，离线验证器仍可凭已固定的共识公钥摘要核验出 VALID。",
      "quorum.drop": "再断开 1 个节点",
      "quorum.hint": "点选任意节点模拟离线或恢复。可用方向键在节点之间移动。",
      "quorum.ok": "模拟 · {n}/16 在线 · 正常签名",
      "quorum.reset": "恢复至 11/16",
      "quorum.share": "签名节点 ({r},{c})",
      "quorum.unmet": "模拟 · {n}/16 在线 · 故障闭锁停签",
      "race.iw10": "IW10 首包窗口 (10 包)",
      "race.legacyDone": "传统证书链需 14 个包传完",
      "race.legacyName": "传统后量子 X.509 多级证书链（终端证书 + 中间 CA + 透明度时间戳）",
      "race.legacyStat": "~20,000 B · 约需 14 个 TCP 数据包",
      "race.legacyWarn": "超出 10 个数据包的初始拥塞窗口",
      "race.play": "开始模拟",
      "race.qtnDone": "MTC 证明仅用 1 个包传完",
      "race.qtnName": "Rootance 默克尔树证书（MTC 内联包含证明）",
      "race.qtnOk": "单个数据包即可完整容纳包含证明",
      "race.qtnStat": "{bytes} B · 仅需 1 个数据包（体积缩减 {pct}）",
      "race.ready": "点击上方按钮开始模拟",
      "race.replay": "再次模拟",
      "race.scale100m": "1 亿张规模",
      "race.scale1k": "1,000 张规模",
      "race.scale1m": "100 万张规模",
      "race.srDone": "模拟完成：Rootance MTC 包含证明仅 <class 'bytes'> 字节（1 个数据包），传统后量子 X.509 证书链则需 14 个数据包与额外往返。",
      "race.stalled": "触发 TCP 窗口限流，等待第 2 轮往返…",
      "race.sub": "选择活跃证书规模，对比示例后量子 X.509 证书链与 Rootance MTC 包含证明的数据量（不含其他握手字段与网络波动）。",
      "race.title": "TLS 握手证明体积模拟",
      "road.browser": "浏览器信任与 Chrome 抗量子政策",
      "road.browserDesc": "Track A 当前以软件原型运行于测试环境。经认证的 FIPS 140-3 Level 3 HSM 硬件托管、合格审计师密钥仪式报告以及 Chrome CQRS 从镜像节点到 MTC CA 的准入均待完成。",
      "road.cqrpPolicy": "Chrome 抗量子根计划政策（MTC）",
      "road.day": "还有 1 天",
      "road.days": "还有 {n} 天",
      "road.deadline": "2027 年 3 月 15 日 · Chrome P-256 停信与自动化里程碑",
      "road.next": "生产环境上线前",
      "road.nextDesc": "仍需完成第三方独立密码学与共识审计、多网络视角域名控制权核验（MPIC）及认证硬件密钥仪式。",
      "road.notice": "当前处于公开测试网启动前的开发阶段，请勿用于生产环境 TLS 私钥或敏感数据托管。",
      "road.policy": "Chrome 根计划政策",
      "road.policyNote": "此政策里程碑适用于 Chrome 根库内的 CA。Rootance 尚无确定的入根排期。",
      "road.ready": "仓库现已提供",
      "road.readyDesc": "可在本地完整体验 ACME v2、默克尔树证书、离线 Module-MP12 PQ-vetKD、抗量子时间戳与多主机 Simplex BFT 共识。",
      "road.title": "演进状态",
      "safe.ledger": "逐块重放公开签发记录",
      "safe.ledgerDesc": "每次签发、密钥轮换与吊销均封入终局区块，任何验证者都能独立重放操作并复核状态承诺。",
      "safe.lock": "用 pq_lock 防止算法降级",
      "safe.lockDesc": "添加 ML-DSA-65 凭证后，开启 pq_lock 即可永久拒绝传统账户签名。下方可交互体验单向棘轮。",
      "safe.revoke": "无门槛优先紧急吊销",
      "safe.revokeDesc": "紧急证书吊销无需账户余额并自动豁免拥堵限流，即时更新 CRL 与 ARI 续期状态。",
      "safe.title": "安全与可验证性",
      "skip": "跳至正文",
      "tool.caa": "DNS CAA 记录生成器",
      "tool.caaIntro": "输入测试域名，在浏览器本地生成 CAA 记录预览。域名不会上传服务器，工具也不会修改 DNS。",
      "tool.guide": "域名接入指南",
      "tool.home": "返回 Rootance 首页",
      "why.compact": "不足 1 KB 的极速证明",
      "why.compactDesc": "分片默克尔树证书支持客户端在微秒级离线验签，即便在 1 亿张活跃证书规模下包含证明也仅约 960 B。",
      "why.more": "查看签名门限与证明体积",
      "why.params": "根委员会采用 11/16 门限，签发 CA 与密钥派生委员会采用 9/13 门限；区块终局由独立的 43/64 验证委员会按 2 秒单调物理时隙确认。",
      "why.pq": "全栈后量子签名",
      "why.pqDesc": "根 CA、签发 CA 与终端证书统一采用 NIST FIPS 204 标准化的 ML-DSA-65 格密码签名。",
      "why.shared": "门限分散托管根密钥",
      "why.sharedDesc": "独立签名节点协同完成授权，根私钥从不在任何单点密钥库中完整拼合。",
      "why.title": "为什么选择 Rootance"
    }
  };

  const CANONICAL_QUORUM = [
    1, 1, 1, 0,
    1, 0, 0, 1,
    1, 0, 2, 1,
    0, 1, 1, 2,
  ];
  const QUORUM_THRESHOLD = 11;

  const RACE_SCALES = {
    '1k':   { bytes: 429, reduction: '97.9%', fillPct: 29 },
    '1m':   { bytes: 748, reduction: '96.3%', fillPct: 51 },
    '100m': { bytes: 960, reduction: '95.2%', fillPct: 66 },
  };
  const PACKET_SLOTS = 20;
  const LEGACY_PACKETS = 14;
  const RTA_PACKETS = 1;

  let currentLang = detectInitialLang();
  let quorumState = [...CANONICAL_QUORUM];
  let pqLocked = false;
  let ratchetMode = 'idle';
  let currentRaceScale = '100m';
  let raceState = 'idle';
  let raceTimers = [];
  let revokeState = 'idle';
  let revokeTimers = [];
  let lastAnnouncedCopyMsg = '';
  const copyTimers = new WeakMap();

  const motionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
  const motionOK = () => document.documentElement.dataset.motion === 'on';

  function setMotion(preference) {
    const on = preference ? preference === 'on' : !motionQuery.matches;
    document.documentElement.dataset.motion = on ? 'on' : 'off';
    document.dispatchEvent(new CustomEvent('rta:motion', { detail: on }));
  }

  function readMotion() {
    try { return localStorage.getItem('rta_motion'); } catch { return null; }
  }

  setMotion(readMotion());
  motionQuery.addEventListener('change', () => setMotion(readMotion()));
  document.getElementById('motion-toggle').addEventListener('click', () => {
    const preference = motionOK() ? 'off' : 'on';
    setMotion(preference);
    try { localStorage.setItem('rta_motion', preference); } catch { /* session only */ }
  });

  function relay(el) {
    if (!el || !motionOK() || typeof el.animate !== 'function') return;
    el.animate(
      [
        { opacity: 0.45, transform: 'scale(1.04)' },
        { opacity: 1, transform: 'scale(1)' },
      ],
      { duration: 160, easing: 'cubic-bezier(0.2, 0.9, 0.1, 1)' }
    );
  }

  function detectInitialLang() {
    const param = new URLSearchParams(window.location.search).get('lang');
    if (param === 'zh' || param === 'en') return param;
    try {
      const saved = window.localStorage.getItem('rta_lang');
      if (saved === 'zh' || saved === 'en') return saved;
    } catch {
      // ignore storage failure in private browsing
    }
    return (navigator.language || '').toLowerCase().startsWith('zh') ? 'zh' : 'en';
  }

  function t(key) {
    return (I18N[currentLang] && I18N[currentLang][key]) || I18N.en[key] || key;
  }

  function fmt(key, vars = {}) {
    return t(key).replace(/\{(\w+)\}/g, (match, name) => (name in vars ? String(vars[name]) : match));
  }

  function renderCountdown() {
    const el = document.getElementById('deadline-text');
    if (!el) return;
    const days = Math.ceil((Date.UTC(2027, 2, 15) - Date.now()) / 86_400_000);
    el.textContent = days > 1 ? fmt('road.days', { n: days }) : days === 1 ? t('road.day') : '';
  }

  const grid = document.getElementById('quorum-grid');
  const action = document.getElementById('quorum-fault');
  function initQuorum() {
    for (let i = 0; i < CANONICAL_QUORUM.length; i++) {
      const node = document.createElement('button');
      node.type = 'button';
      node.className = 'share-btn';
      node.tabIndex = i === 0 ? 0 : -1;
      if (CANONICAL_QUORUM[i] === 2) node.dataset.tail = 'true';
      node.addEventListener('click', () => {
        quorumState[i] = quorumState[i] ? 0 : CANONICAL_QUORUM[i] || 1;
        renderQuorum();
      });
      grid.append(node);
    }
    const nodes = [...grid.querySelectorAll('button')];
    grid.addEventListener('focusin', ({ target }) => {
      nodes.forEach(node => { node.tabIndex = node === target ? 0 : -1; });
    });
    grid.addEventListener('keydown', event => {
      const i = nodes.indexOf(event.target);
      const next = {
        ArrowRight: i + 1, ArrowLeft: i - 1, ArrowDown: i + 4, ArrowUp: i - 4,
        Home: 0, End: nodes.length - 1,
      }[event.key];
      if (next === undefined || event.metaKey || event.altKey || event.ctrlKey) return;
      event.preventDefault();
      nodes[(next + nodes.length) % nodes.length].focus();
    });
    action.addEventListener('click', () => {
      const initial = atDefaultQuorum();
      quorumState = [...CANONICAL_QUORUM];
      if (initial) quorumState[0] = 0;
      renderQuorum();
    });
  }

  function atDefaultQuorum() {
    return quorumState.every((share, i) => share === CANONICAL_QUORUM[i]);
  }

  function renderQuorum() {
    const active = quorumState.filter(Boolean).length;
    const valid = active >= QUORUM_THRESHOLD;
    grid.closest('aside').dataset.valid = String(valid);
    grid.dataset.bridge = String(Boolean(quorumState[10] && quorumState[15]));
    grid.querySelectorAll('button').forEach((btn, i) => {
      btn.setAttribute('aria-pressed', String(Boolean(quorumState[i])));
      btn.setAttribute('aria-label', fmt('quorum.share', { r: Math.floor(i / 4) + 1, c: i % 4 + 1 }));
    });
    document.getElementById('quorum-state-text').textContent =
      fmt(valid ? 'quorum.ok' : 'quorum.unmet', { n: active });
    action.textContent = t(atDefaultQuorum() ? 'quorum.drop' : 'quorum.reset');
    document.dispatchEvent(new CustomEvent('rta:quorum', { detail: { valid, state: [...quorumState] } }));
  }

  function clearRaceTimers() {
    raceTimers.forEach((id) => window.clearTimeout(id));
    raceTimers = [];
    document.querySelectorAll('.ack-pkt').forEach((el) => el.remove());
  }

  function buildTrackSegments(trackEl, filledCount, kind, fillPct = 100) {
    if (!trackEl) return;
    const nodes = [];
    for (let i = 0; i < PACKET_SLOTS; i += 1) {
      const seg = document.createElement('span');
      seg.className = 'pkt-seg';
      if (i < filledCount) {
        seg.dataset.filled = kind;
        if (kind === 'rta') seg.style.setProperty('--fill-pct', `${fillPct}%`);
      }
      nodes.push(seg);
    }
    trackEl.replaceChildren(...nodes);
  }

  function renderHandshakeText() {
    const cfg = RACE_SCALES[currentRaceScale] || RACE_SCALES['100m'];
    const legStat = document.getElementById('race-legacy-stat');
    const qtnStat = document.getElementById('race-rta-stat');
    const legState = document.getElementById('race-legacy-state');
    const qtnState = document.getElementById('race-rta-state');
    const playBtn = document.getElementById('race-play-btn');

    if (legStat) legStat.textContent = t('race.legacyStat');
    if (qtnStat) qtnStat.textContent = fmt('race.qtnStat', { bytes: cfg.bytes, pct: cfg.reduction });
    if (playBtn) playBtn.textContent = raceState === 'done' ? t('race.replay') : t('race.play');

    if (legState && qtnState) {
      if (raceState === 'idle') {
        legState.textContent = t('race.ready');
        qtnState.textContent = t('race.ready');
      } else if (raceState === 'rta-done') {
        legState.textContent = t('race.ready');
        qtnState.textContent = t('race.qtnDone');
      } else if (raceState === 'stalled') {
        legState.textContent = t('race.stalled');
        qtnState.textContent = t('race.qtnDone');
      } else if (raceState === 'done') {
        legState.textContent = t('race.legacyDone');
        qtnState.textContent = t('race.qtnDone');
      }
    }
  }

  function announceRaceComplete() {
    const sr = document.getElementById('race-status-sr');
    if (!sr) return;
    const cfg = RACE_SCALES[currentRaceScale] || RACE_SCALES['100m'];
    sr.textContent = '';
    requestAnimationFrame(() => {
      sr.textContent = fmt('race.srDone', { bytes: cfg.bytes });
    });
  }

  function playHandshakeRace() {
    clearRaceTimers();
    const legTrack = document.getElementById('track-legacy');
    const qtnTrack = document.getElementById('track-rta');
    if (!legTrack || !qtnTrack) return;

    const cfg = RACE_SCALES[currentRaceScale] || RACE_SCALES['100m'];

    if (!motionOK()) {
      buildTrackSegments(legTrack, LEGACY_PACKETS, 'legacy');
      buildTrackSegments(qtnTrack, RTA_PACKETS, 'rta', cfg.fillPct);
      raceState = 'done';
      renderHandshakeText();
      announceRaceComplete();
      return;
    }

    buildTrackSegments(legTrack, 0, 'legacy');
    buildTrackSegments(qtnTrack, 0, 'rta', cfg.fillPct);
    raceState = 'idle';
    renderHandshakeText();

    const legSegs = Array.from(legTrack.children);
    const qtnSegs = Array.from(qtnTrack.children);

    raceTimers.push(
      window.setTimeout(() => {
        if (qtnSegs[0]) {
          qtnSegs[0].dataset.filled = 'rta';
          qtnSegs[0].style.setProperty('--fill-pct', `${cfg.fillPct}%`);
          qtnSegs[0].dataset.animating = 'true';
        }
        if (raceState === 'idle') raceState = 'rta-done';
        renderHandshakeText();
      }, 95)
    );
    raceTimers.push(
      window.setTimeout(() => {
        if (qtnSegs[0]) delete qtnSegs[0].dataset.animating;
      }, 320)
    );

    for (let i = 0; i < LEGACY_PACKETS; i += 1) {
      const stallOffset = i >= 10 ? 480 : 0;
      const delay = 80 + i * 55 + stallOffset;
      raceTimers.push(
        window.setTimeout(() => {
          if (legSegs[i]) {
            legSegs[i].dataset.filled = 'legacy';
            legSegs[i].dataset.animating = 'true';
            raceTimers.push(
              window.setTimeout(() => {
                if (legSegs[i]) delete legSegs[i].dataset.animating;
              }, 180)
            );
          }
          if (i === 9) {
            raceState = 'stalled';
            renderHandshakeText();
            const wrap = legTrack.parentElement;
            if (wrap) {
              const ack = document.createElement('span');
              ack.className = 'ack-pkt';
              ack.setAttribute('aria-hidden', 'true');
              wrap.append(ack);
              raceTimers.push(window.setTimeout(() => ack.remove(), 500));
            }
          }
          if (i === LEGACY_PACKETS - 1) {
            raceState = 'done';
            renderHandshakeText();
            announceRaceComplete();
          }
        }, delay)
      );
    }
  }

  function initHandshakeRace() {
    const legTrack = document.getElementById('track-legacy');
    const qtnTrack = document.getElementById('track-rta');
    const cfg = RACE_SCALES[currentRaceScale] || RACE_SCALES['100m'];
    buildTrackSegments(legTrack, LEGACY_PACKETS, 'legacy');
    buildTrackSegments(qtnTrack, RTA_PACKETS, 'rta', cfg.fillPct);

    document.querySelectorAll('[data-race-scale]').forEach((btn) => {
      btn.addEventListener('click', () => {
        currentRaceScale = btn.dataset.raceScale || '100m';
        document.querySelectorAll('[data-race-scale]').forEach((b) => {
          b.setAttribute('aria-pressed', String(b === btn));
        });
        playHandshakeRace();
      });
    });

    document.getElementById('race-play-btn')?.addEventListener('click', () => {
      playHandshakeRace();
    });
  }

  function initRatchet() {
    const btnEs = document.getElementById('ratchet-es');
    const btnMl = document.getElementById('ratchet-ml');
    const reset = document.getElementById('ratchet-reset');
    if (!btnEs || !btnMl || !reset) return;

    btnMl.addEventListener('click', () => {
      const engaging = !pqLocked;
      pqLocked = true;
      ratchetMode = 'engaged';
      renderRatchet();
      if (engaging && motionOK()) {
        relay(document.getElementById('ratchet-status'));
        const pawl = btnMl.parentElement?.querySelector('span');
        if (pawl && typeof pawl.animate === 'function') {
          pawl.animate([{ translate: '0 0' }, { translate: '6px 0' }], { duration: 180, easing: 'cubic-bezier(0.2, 0.9, 0.1, 1)' });
        }
      }
    });

    btnEs.addEventListener('click', () => {
      if (!pqLocked) return;
      btnEs.classList.remove('ratchet-shake');
      void btnEs.offsetWidth;
      btnEs.classList.add('ratchet-shake');
      ratchetMode = 'rejected';
      renderRatchet();
    });

    reset.addEventListener('click', () => {
      btnMl.focus();
      pqLocked = false;
      ratchetMode = 'idle';
      renderRatchet();
    });
  }

  function renderRatchet() {
    const status = document.getElementById('ratchet-status');
    const btnEs = document.getElementById('ratchet-es');
    const btnMl = document.getElementById('ratchet-ml');
    const row = document.getElementById('ratchet-msg-row');
    const msg = document.getElementById('ratchet-msg');
    const reset = document.getElementById('ratchet-reset');
    if (!status || !btnEs || !btnMl || !row || !msg || !reset) return;

    if (!pqLocked) {
      status.dataset.locked = 'false';
      status.textContent = t('crypto.modeDual');
      btnEs.dataset.active = 'true';
      btnEs.dataset.disabledVisual = 'false';
      btnMl.dataset.active = 'false';
      row.dataset.tone = 'idle';
      msg.textContent = t('crypto.lockIdle');
      reset.hidden = true;
    } else {
      status.dataset.locked = 'true';
      status.textContent = t('crypto.modeLocked');
      btnEs.dataset.active = 'false';
      btnEs.dataset.disabledVisual = 'true';
      btnMl.dataset.active = 'true';
      reset.hidden = false;
      if (ratchetMode === 'rejected') {
        row.dataset.tone = 'err';
        msg.textContent = t('crypto.lockRejected');
      } else {
        row.dataset.tone = 'ok';
        msg.textContent = t('crypto.lockEngaged');
      }
    }
  }

  function clearRevokeTimers() {
    revokeTimers.forEach((id) => window.clearTimeout(id));
    revokeTimers = [];
  }

  function renderRevokeDrill() {
    const badge = document.getElementById('revoke-badge');
    const btn = document.getElementById('revoke-run-btn');
    const msg = document.getElementById('revoke-status-msg');
    const steps = document.querySelectorAll('#revoke-steps .revoke-step');
    if (!badge || !btn || !msg) return;

    if (revokeState === 'idle') {
      badge.dataset.revoked = 'false';
      badge.textContent = t('crypto.revActive');
      btn.textContent = t('crypto.revBtn');
      msg.textContent = t('crypto.revIdle');
      steps.forEach((s) => { s.dataset.done = 'false'; });
    } else if (revokeState === 'running') {
      badge.dataset.revoked = 'false';
      badge.textContent = t('crypto.revActive');
      btn.textContent = t('crypto.revResetBtn');
      msg.textContent = t('crypto.revRunning');
    } else {
      badge.dataset.revoked = 'true';
      badge.textContent = t('crypto.revDoneBadge');
      btn.textContent = t('crypto.revResetBtn');
      msg.textContent = t('crypto.revComplete');
      steps.forEach((s) => { s.dataset.done = 'true'; });
    }
  }

  function initRevokeDrill() {
    const btn = document.getElementById('revoke-run-btn');
    if (!btn) return;

    btn.addEventListener('click', () => {
      clearRevokeTimers();
      const steps = Array.from(document.querySelectorAll('#revoke-steps .revoke-step'));

      if (revokeState !== 'idle') {
        revokeState = 'idle';
        renderRevokeDrill();
        return;
      }

      if (!motionOK()) {
        revokeState = 'done';
        renderRevokeDrill();
        return;
      }

      revokeState = 'running';
      steps.forEach((s) => { s.dataset.done = 'false'; });
      renderRevokeDrill();

      steps.forEach((stepEl, idx) => {
        revokeTimers.push(
          window.setTimeout(() => {
            stepEl.dataset.done = 'true';
            if (idx === steps.length - 1) {
              revokeState = 'done';
              renderRevokeDrill();
              const badge = document.getElementById('revoke-badge');
              if (badge && typeof badge.animate === 'function') {
                badge.animate([{ scale: '1.16' }, { scale: '1' }], { duration: 160, easing: 'cubic-bezier(0.2, 0.9, 0.1, 1)' });
              }
            }
          }, 150 + idx * 210)
        );
      });
    });
  }

  function renderCaa() {
    const domain = document.getElementById('caa-domain');
    const wild = document.getElementById('caa-wild');
    const output = document.getElementById('caa-output');
    const raw = domain.value.trim().toLowerCase();
    const name = raw.replace(/^https?:\/\//, '').split('/')[0].replace(/:\d+$/, '').replace(/\.$/, '');
    const labels = name.split('.');
    const valid = name.length <= 253 && labels.length >= 2 && !/^\d+$/.test(labels[labels.length - 1])
      && labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
    const message = valid ? '' : t('caa.invalid');
    domain.setCustomValidity(message);
    domain.setAttribute('aria-invalid', String(!valid));
    document.getElementById('caa-error').textContent = message;
    const tag = wild.checked ? 'issuewild' : 'issue';
    output.textContent = valid ? `${name}. IN CAA 0 ${tag} "${CAA_HOST}"` : '';
    document.querySelector('[commandfor="caa-output"]').disabled = !valid;
  }

  function setCopyButtonText(button, text) {
    const label = button.querySelector('.copy-label');
    if (label) label.textContent = text;
    else button.textContent = text;
  }

  function legacyCopy(text) {
    const previousFocus = document.activeElement;
    const field = Object.assign(document.createElement('textarea'), { value: text });
    field.setAttribute('readonly', '');
    field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0';
    document.body.append(field);
    field.select();
    try {
      return document.execCommand('copy');
    } finally {
      field.remove();
      if (previousFocus && typeof previousFocus.focus === 'function') {
        previousFocus.focus({ preventScroll: true });
      }
    }
  }

  function reportCopy(button, ok) {
    const tip = button.nextElementSibling;
    clearTimeout(copyTimers.get(button));
    button.removeAttribute('data-copied');
    button.removeAttribute('data-failed');

    let message = ok ? t('btn.copied') : t('btn.copyFail');
    if (message === lastAnnouncedCopyMsg) message += '\u00A0';
    lastAnnouncedCopyMsg = message;

    if (tip) tip.textContent = '';
    void button.offsetWidth;
    button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
    setCopyButtonText(button, ok ? `✓ ${t('btn.copied')}` : t('btn.copyFail'));
    if (tip) {
      requestAnimationFrame(() => {
        tip.textContent = message;
      });
    }

    copyTimers.set(
      button,
      window.setTimeout(() => {
        button.removeAttribute('data-copied');
        button.removeAttribute('data-failed');
        setCopyButtonText(button, t('btn.copy'));
        if (tip) tip.textContent = '';
      }, 1800)
    );
  }

  async function executeCopy(button, target) {
    const text = target.matches('input, textarea')
      ? target.value
      : (target.innerText || target.textContent || '').trim();
    if (!text) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else if (!legacyCopy(text)) {
        throw new Error('copy-unavailable');
      }
      reportCopy(button, true);
    } catch {
      try {
        if (legacyCopy(text)) {
          reportCopy(button, true);
          return;
        }
      } catch {
        // fall through
      }
      reportCopy(button, false);
    }
  }

  function initCopyButtons() {
    if ('commandForElement' in HTMLButtonElement.prototype) {
      document.addEventListener(
        'command',
        (event) => {
          if (event.command === '--copy' && event.source && event.target) {
            executeCopy(event.source, event.target);
          }
        },
        true
      );
    } else {
      document.addEventListener('click', (event) => {
        if (event.defaultPrevented) return;
        const button = event.target.closest('button[command="--copy"]');
        if (!button) return;
        const target = document.getElementById(button.getAttribute('commandfor') || '');
        if (target) executeCopy(button, target);
      });
    }
  }

  function initNavigation() {
    const menu = document.getElementById('site-menu');
    const toggle = document.getElementById('mobile-menu-btn');
    const desktop = matchMedia('(min-width: 62rem)');
    const native = 'popover' in HTMLElement.prototype;
    function sync(open) {
      toggle.setAttribute('aria-expanded', String(open));
      toggle.textContent = t(open ? 'nav.close' : 'nav.menu');
    }
    function close() {
      if (desktop.matches) return;
      if (native) menu.hidePopover();
      else menu.hidden = true;
      sync(false);
    }
    function layout() {
      const focused = menu.contains(document.activeElement);
      if (desktop.matches) {
        menu.removeAttribute('popover');
        menu.hidden = false;
      } else {
        if (native) menu.setAttribute('popover', 'auto');
        else menu.hidden = true;
        if (focused) toggle.focus();
      }
      sync(false);
    }
    if (native) {
      menu.addEventListener('toggle', event => sync(event.newState === 'open'));
    } else {
      toggle.addEventListener('click', () => {
        menu.hidden = !menu.hidden;
        sync(!menu.hidden);
      });
      document.addEventListener('keydown', event => {
        if (event.key === 'Escape' && !desktop.matches && !menu.hidden) {
          close();
          toggle.focus();
        }
      });
      document.addEventListener('click', event => {
        if (!menu.contains(event.target) && !toggle.contains(event.target)) close();
      });
    }
    menu.addEventListener('click', event => {
      if (event.target.closest('a')) close();
    });
    desktop.addEventListener('change', layout);
    layout();

    const links = [...menu.querySelectorAll('a')];
    const sections = links.map(link => document.querySelector(link.hash));
    let scheduled = false;
    function markSection() {
      scheduled = false;
      const visible = sections.findIndex(section => {
        const rect = section.getBoundingClientRect();
        return rect.top <= 96 && rect.bottom > 96;
      });
      const end = window.scrollY + innerHeight >= document.documentElement.scrollHeight - 1;
      links.forEach((link, index) => {
        if (end ? link.hash === '#roadmap' : index === visible) link.setAttribute('aria-current', 'location');
        else link.removeAttribute('aria-current');
      });
    }
    const schedule = () => {
      if (!scheduled) requestAnimationFrame(markSection);
      scheduled = true;
    };
    window.addEventListener('scroll', schedule, { passive: true });
    new ResizeObserver(schedule).observe(document.body);
    schedule();
  }

  function applyLanguage(lang) {
    currentLang = lang;
    document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
    document.title = t(page + '.title');
    document.querySelectorAll('meta[name="description"],meta[property="og:description"],meta[name="twitter:description"]')
      .forEach(meta => { meta.content = t(page + '.description'); });
    document.querySelectorAll('meta[property="og:title"],meta[name="twitter:title"]')
      .forEach(meta => { meta.content = document.title; });
    document.querySelectorAll('[data-lang-btn]').forEach(btn => {
      btn.setAttribute('aria-pressed', String(btn.dataset.langBtn === lang));
    });
    document.querySelectorAll('[data-i18n]').forEach(el => {
      const button = el.closest('.copy-button');
      const key = el.dataset.i18n;
      if (key === 'btn.copy' && button?.hasAttribute('data-copied')) {
        el.textContent = `✓ ${t('btn.copied')}`;
        const tip = button.nextElementSibling;
        if (tip && tip.textContent) tip.textContent = t('btn.copied');
      } else if (key === 'btn.copy' && button?.hasAttribute('data-failed')) {
        el.textContent = t('btn.copyFail');
        const tip = button.nextElementSibling;
        if (tip && tip.textContent) tip.textContent = t('btn.copyFail');
      } else el.textContent = t(key);
    });
    document.querySelectorAll('[data-i18n-aria]').forEach(el => {
      el.setAttribute('aria-label', t(el.dataset.i18nAria));
    });
    document.querySelectorAll('[data-doc]').forEach(link => {
      const doc = link.dataset.doc;
      const suffix = lang === 'zh' && doc !== 'api-reference' ? '.zh-CN.md' : '.md';
      const anchor = link.dataset[lang + 'Anchor'] || '';
      link.href = `${DOCS_BASE}/${doc}${suffix}${anchor}`;
    });
    document.querySelectorAll('[data-local]').forEach(link => {
      const url = new URL(link.href);
      url.searchParams.set('lang', lang);
      link.href = url.href;
    });
    if (page === 'home') {
      const toggle = document.getElementById('mobile-menu-btn');
      if (toggle.getAttribute('aria-expanded') === 'true') toggle.textContent = t('nav.close');
      renderCountdown();
      renderQuorum();
      renderHandshakeText();
      renderRatchet();
      renderRevokeDrill();
    } else if (page === 'caa') renderCaa();
    try { localStorage.setItem('rta_lang', lang); } catch { /* storage is optional */ }
  }

  document.querySelectorAll('[data-lang-btn]').forEach(button => {
    button.addEventListener('click', () => {
      const lang = button.dataset.langBtn;
      if (lang === currentLang) return;
      const url = new URL(location.href);
      url.searchParams.set('lang', lang);
      history.replaceState(history.state, '', url);
      if (motionOK() && document.startViewTransition) {
        document.startViewTransition(() => applyLanguage(lang));
      } else applyLanguage(lang);
    });
  });
  if (page === 'home') {
    initNavigation();
    initQuorum();
    initHandshakeRace();
    initRatchet();
    initRevokeDrill();
    document.querySelector('#roadmap details').addEventListener('toggle', renderCountdown);
  } else if (page === 'caa') {
    document.getElementById('caa-domain').addEventListener('input', renderCaa);
    document.getElementById('caa-wild').addEventListener('change', renderCaa);
  }
  initCopyButtons();
  applyLanguage(currentLang);
})();
