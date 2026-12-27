import type { Messages } from './en'

export const zh: Messages = {
	meta: {
		homeTitle: 'Rootance · 去中心化后量子信任根网络',
		homeDescription:
			'为数字世界构建去中心化信任根网络。开源后量子门限 PKI、默克尔树证书（MTC）与可验证机密密钥派生。',
		caaTitle: 'DNS CAA 记录生成器 · Rootance',
		caaDescription: '在本地预览测试域名的 Rootance CAA 记录。修改 DNS 前请核对现有 CA 授权。'
	},
	a11y: {
		skip: '跳至正文',
		home: 'Rootance 首页',
		lang: '语言切换',
		primaryNav: '主导航',
		mobileNav: '移动端导航',
		quorumGrid: '16 个独立根签名节点分片',
		quorumPlate: '根密钥门限签名模拟',
		raceScale: '全网活跃证书规模',
		smtChart: '包含证明体积：2-3 张证书为 158 字节，1 亿张证书为 960 字节'
	},
	nav: {
		menu: '菜单',
		close: '关闭',
		why: '核心架构',
		scenarios: '应用场景',
		quickstart: '本地快速体验',
		security: '安全验证',
		roadmap: '演进状态',
		caa: 'CAA 工具'
	},
	motion: {
		pause: '暂停动画',
		play: '播放动画'
	},
	ui: {
		copy: '复制',
		copied: '已复制',
		copyFail: '复制失败',
		copyCtxCaa: ' DNS CAA 记录',
		close: '关闭'
	},
	hero: {
		stage: '测试网前开发原型 · 仅供验证评估',
		line1: '信任交给门限，',
		line2: '而非单点密钥库。',
		sub: '为数字世界构建去中心化信任根网络。Rootance 提供开源的后量子门限 PKI、默克尔树证书与可验证密钥派生——根密钥须满 16 个独立节点中的至少 11 方达成一致方可签发。',
		run: '本地快速体验',
		whitepaper: '阅读白皮书',
		skipDemo: '跳过根签名演示'
	},
	quorum: {
		drop: '再断开 1 个节点',
		reset: '恢复至 11/16',
		hint: '点选任意节点模拟离线或恢复。可用方向键在节点之间移动。',
		ok: (n: number) => `模拟 · ${n}/16 在线 · 正常签名`,
		unmet: (n: number) => `模拟 · ${n}/16 在线 · 故障闭锁停签`,
		share: (r: number, c: number) => `签名节点 (${r},${c})`
	},
	why: {
		title: '为什么选择 Rootance',
		pq: '全栈后量子签名',
		pqDesc: '根 CA、签发 CA 与终端证书统一采用 NIST FIPS 204 标准化的 ML-DSA-65 格密码签名。',
		shared: '门限分散托管根密钥',
		sharedDesc: '独立签名节点协同完成授权，根私钥从不在任何单点密钥库中完整拼合。',
		compact: '不足 1 KB 的极速证明',
		compactDesc:
			'分片默克尔树证书支持客户端在微秒级离线验签，即便在 1 亿张活跃证书规模下包含证明也仅约 960 B。',
		more: '查看签名门限与证明体积',
		params:
			'根委员会采用 11/16 门限，签发 CA 与密钥派生委员会采用 9/13 门限；区块终局由独立的 43/64 验证委员会按 2 秒单调物理时隙确认。'
	},
	race: {
		title: 'TLS 握手证明体积模拟',
		sub: '选择活跃证书规模，对比示例后量子 X.509 证书链与 Rootance MTC 包含证明的数据量（不含其他握手字段与网络波动）。',
		scale1k: '1,000 张规模',
		scale1m: '100 万张规模',
		scale100m: '1 亿张规模',
		play: '开始模拟',
		replay: '再次模拟',
		legacyName: '传统后量子 X.509 多级证书链（终端证书 + 中间 CA + 透明度时间戳）',
		legacyStat: '~20,000 B · 约需 14 个 TCP 数据包',
		legacyWarn: '超出 10 个数据包的初始拥塞窗口',
		legacyDone: '传统证书链需 14 个包传完',
		iw10: 'IW10 首包窗口 (10 包)',
		qtnName: 'Rootance 默克尔树证书（MTC 内联包含证明）',
		qtnStat: (bytes: number, pct: string) => `${bytes} B · 仅需 1 个数据包（体积缩减 ${pct}）`,
		qtnOk: '单个数据包即可完整容纳包含证明',
		qtnDone: 'MTC 证明仅用 1 个包传完',
		ready: '点击上方按钮开始模拟',
		stalled: '触发 TCP 窗口限流，等待第 2 轮往返…',
		srDone: (bytes: number) =>
			`模拟完成。Rootance MTC 包含证明为 ${bytes} 字节，占 1 个数据包。传统后量子 X.509 证书链需要 14 个数据包和一次额外往返。`
	},
	arch: {
		title: '双轨信任路径',
		bTag: 'Track B · 本地开发网可验证',
		b: '应用与 AI 智能体',
		bDesc:
			'应用可直接锚定 Rootance 信任根，离线核验服务证书、AI 智能体身份、机密派生密钥与可信时间戳。',
		keys: '按身份密钥派生',
		time: '可信时间与时间锁',
		agent: '可验证应用状态 (QVSP)',
		aTag: 'Track A · 尚未进入公共浏览器根库',
		a: '公共浏览器与 HTTPS',
		aDesc:
			'用本地根测试 RFC 8555 ACME v2 自动签发、IETF PLANTS 默克尔树证书与续期。公共浏览器内置信任仍需独立硬件审计与根计划准入。',
		mtc: '默克尔树证书 (MTC)',
		aLink: '浏览器入根路线',
		diagram: '查看双轨信任根结构',
		caption:
			'应用原生根（左，金色）与浏览器公共根（右，银色）共享底层可验证账本，各自严格执行隔离的信任策略。'
	},
	qs: {
		title: '本地快速体验',
		lead: '只需稳定版 Rust 工具链、curl 与两个终端，即可体验抗量子时间戳签发与离线核验。',
		build: '编译本地模拟器与 CLI',
		node: '启动本地开发网',
		keep: '在终端一启动本地节点并严格绑定 127.0.0.1:18880 回环地址（仅使用隔离测试密钥）。',
		cli: '生成抗量子密钥并加盖可信时间戳',
		keys: '在终端二生成 ML-DSA-65 密钥，并将本地 README.md 的 SHA3-256 摘要锚定至终局区块（原文件留在本机）。',
		proof: '离线核验时间戳凭证',
		valid: '即使停止终端一的节点进程，离线验证器仍可凭已固定的共识公钥摘要核验出 VALID。',
		other: '工作区编译检查与轻量门限协议验收',
		checkHelp: '面向 16 GB 内存开发机的有界并发工作区校验与轻量门限验收。'
	},
	safe: {
		title: '安全与可验证性',
		lock: '用 pq_lock 防止算法降级',
		lockDesc:
			'添加 ML-DSA-65 凭证后，开启 pq_lock 即可永久拒绝传统账户签名。下方可交互体验单向棘轮。',
		revoke: '无门槛优先紧急吊销',
		revokeDesc:
			'试着吊销一张通过 ACME 签发的 X.509 叶证书。吊销请求不受常规限流影响，也无需账户余额。',
		ledger: '逐块重放公开签发记录',
		ledgerDesc: '每次签发、密钥轮换与吊销均封入终局区块，任何验证者都能独立重放操作并复核状态承诺。'
	},
	cap: {
		caption: '核心密码学能力',
		service: '核心能力',
		spec: '密码学架构规格',
		mtc: '默克尔树证书 (MTC)',
		mtcVal: 'IETF PLANTS · < 1 KB 微秒级离线验签',
		x509: '门限 X.509 与 ACME v2',
		x509Val: '11/16 根 · 9/13 签发 CA (ML-DSA-65)',
		vetkd: '按身份机密密钥派生',
		vetkdVal: '离线 Module-MP12 PQ-vetKD',
		time: '可信时间与时间锁',
		timeVal: '可验证时间戳 · UTC 公开时间锁',
		custody: '无庄家门限主密钥托管',
		custodyVal: '抗恶意无发牌方 MPC · 跨届主动重分享'
	},
	crypto: {
		lockPolicy: '账户签名策略',
		modeDual: '平滑过渡兼容态',
		modeLocked: '已永久锁定抗量子',
		btnEs: '传统 ES256 签名',
		btnMl: 'ML-DSA-65 + 开启 pq_lock',
		lockIdle: '先开启 pq_lock，再尝试 ES256 签名。',
		lockEngaged: '已锁定 (pq_lock = true)！现在试着点击左侧「传统 ES256 签名」模拟降级攻击。',
		lockRejected: '拦截成功：所有状态变更路径已永久拒绝传统 ES256 签名。',
		lockReset: '重置演示',
		revWallet: '通道状态：紧急吊销优先队列 · 豁免拥堵限流',
		revActive: '证书生效中',
		revDoneBadge: '已紧急吊销 · 优先通道',
		revStep1: '1. 发起紧急吊销',
		revStep2: '2. 豁免拥堵限流',
		revStep3: '3. 更新签发 CA 的 CRL 和续期信息（ARI）',
		revBtn: '模拟紧急吊销',
		revResetBtn: '重置演练',
		revIdle: '就绪 · 绝不受队列拥堵阻碍',
		revRunning: '正在通过优先通道执行紧急吊销…',
		revComplete: '✓ 已在单个区块内完成吊销，CRL 和 ARI 已更新',
		auditSummary: '密码学参数与证明规格',
		smtTitle: '默克尔包含证明体积对数增长曲线（158 B → 960 B）',
		smtDesc: '不同活跃证书规模下的路径压缩包含证明体积示例。',
		smtAxis: '全网同时活跃证书规模（对数刻度）',
		paramsTitle: '公开可审计格密码参数与可验证状态承诺',
		paramsDesc:
			'每个终局区块提交域分离的状态根与透明日志承诺。以下比特安全度为内部 Core-SVP 估算值，待第三方密码学审计：',
		p1: '根 11-of-16 / 签发 CA 9-of-13；无发牌方抗恶意 Profile P2 MPC 与 128 B 定长 WAL 墓碑日志。',
		p2: '多主机 ML-DSA-65 BFT 终局，配合高度 8 默克尔树区块 (MTB) 与 30 时隙 Plonky3 STARK 地标。',
		p3: '约 52 μs 离线 FO-IBE 加密，结合 RLWE-2048 盲化提取与主公钥不变跨届重分享。',
		p4: '58 次查询 Proven Johnson-Bound Plonky3 STARK 证明，支撑作恶归因、份额重分配与终局轻客户端校验。',
		standards: '已实现的国际密码与 PKI 标准'
	},
	road: {
		title: '演进状态',
		ready: '仓库现已提供',
		readyDesc:
			'可在本地完整体验 ACME v2、默克尔树证书、离线 Module-MP12 PQ-vetKD、抗量子时间戳与多主机 Simplex BFT 共识。',
		next: '生产环境上线前',
		nextDesc:
			'仍需完成第三方独立密码学与共识审计、多网络视角域名控制权核验（MPIC）及认证硬件密钥仪式。',
		browser: '浏览器信任与 Chrome 抗量子政策',
		browserDesc:
			'Track A 当前以软件原型运行于测试环境。经认证的 FIPS 140-3 Level 3 HSM 硬件托管、合格审计师密钥仪式报告以及 Chrome CQRS 从镜像节点到 MTC CA 的准入均待完成。',
		deadline: '2027 年 3 月 15 日 · Chrome 自动化要求',
		day: '还有 1 天',
		days: (n: number) => `还有 ${n} 天`,
		policyNote: '此政策里程碑适用于 Chrome 根库内的 CA。Rootance 尚无确定的入根排期。',
		policy: 'Chrome 根计划政策',
		cqrpPolicy: 'Chrome 抗量子根计划政策（MTC）',
		notice: '当前处于公开测试网启动前的开发阶段，请勿用于生产环境 TLS 私钥或敏感数据托管。'
	},
	tool: {
		caa: 'DNS CAA 记录生成器',
		caaIntro:
			'输入测试域名，在浏览器本地生成 CAA 记录预览。域名不会上传服务器，工具也不会修改 DNS。',
		guide: '域名接入指南',
		home: '返回 Rootance 首页',
		label: '测试域名',
		recordLabel: 'CAA 资源记录 · ACME 签发完成前 8 小时内强制复核',
		wild: '通配符域名 (issuewild)',
		invalid: '请输入有效的域名，例如 example.com。通配符请勾选复选框。',
		hint: '测试期间请保留现有 CA 的授权。仅配置 rootance.org 可能导致当前生产 CA 无法自动续期。Rootance 当前处于公开测试网启动前的开发阶段。'
	},
	foot: {
		docs: '技术文档',
		guide: '用户指南',
		api: 'API 参考',
		acct: 'AccountId 规范',
		project: '项目',
		github: 'GitHub 仓库',
		whitepaper: '白皮书',
		blueprint: '协议蓝图',
		gov: '治理与权责',
		tools: '开发者工具',
		custody: '主密钥托管科普',
		brand: '品牌资产'
	},
	errorPage: {
		notFoundTitle: '页面未找到',
		notFoundBody: '你访问的地址在 rootance.org 上不存在。',
		errorTitle: '页面出现异常',
		errorBody: '渲染页面时发生了意外错误。',
		homeCta: '返回 Rootance 首页',
		caaCta: 'DNS CAA 记录生成器'
	}
}
