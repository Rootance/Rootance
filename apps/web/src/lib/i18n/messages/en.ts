export const en = {
	meta: {
		homeTitle: 'Rootance · Decentralized Post-Quantum Root of Trust',
		homeDescription:
			'Building a decentralized root of trust for the digital world. Open-source post-quantum threshold PKI, Merkle Tree Certificates, and verifiable key derivation.',
		caaTitle: 'DNS CAA generator · Rootance',
		caaDescription: 'Preview a Rootance CAA record for your test domain locally before editing DNS.'
	},
	a11y: {
		skip: 'Skip to content',
		home: 'Rootance Home',
		lang: 'Language',
		primaryNav: 'Primary',
		mobileNav: 'Mobile navigation',
		quorumGrid: '16 independent root signer shares',
		quorumPlate: 'Root signing simulation',
		raceScale: 'Active certificates on network',
		smtChart:
			'Inclusion proof byte sizes from 158 bytes at 2-3 certificates to 960 bytes at 100 million certificates'
	},
	nav: {
		menu: 'Menu',
		close: 'Close',
		why: 'Overview',
		scenarios: 'Use cases',
		quickstart: 'Run locally',
		security: 'Security',
		roadmap: 'Roadmap',
		caa: 'CAA Tool'
	},
	motion: {
		pause: 'Pause animation',
		play: 'Play animation'
	},
	ui: {
		copy: 'Copy',
		copied: 'Copied',
		copyFail: 'Copy failed',
		copyCtxCaa: ' DNS CAA record',
		close: 'Close'
	},
	hero: {
		stage: 'Pre-Testnet Prototype · Testing only',
		line1: 'Trust a quorum,',
		line2: 'not a key vault.',
		sub: 'Building a decentralized root of trust for the digital world. Rootance delivers open-source post-quantum threshold PKI, Merkle Tree Certificates, and verifiable key derivation—requiring at least 11 of 16 independent nodes to sign with the root key.',
		run: 'Run locally',
		whitepaper: 'Read the whitepaper',
		skipDemo: 'Skip the signing demo'
	},
	quorum: {
		drop: 'Drop one more node',
		reset: 'Reset to 11/16',
		hint: 'Toggle any node to simulate an outage. Use the arrow keys to move between nodes.',
		ok: (n: number) => `Demo · ${n}/16 online · Signing`,
		unmet: (n: number) => `Demo · ${n}/16 online · Halted`,
		share: (r: number, c: number) => `Signer (${r},${c})`
	},
	why: {
		title: 'Why Rootance',
		pq: 'Post-quantum signatures',
		pqDesc:
			'Root, issuing CA and subscriber certificates use ML-DSA-65, the lattice signature algorithm standardized in FIPS 204.',
		shared: 'Threshold root custody',
		sharedDesc:
			'Independent signers co-authorize every signature without assembling the root private key in a single vault.',
		compact: 'Sub-kilobyte MTC proofs',
		compactDesc:
			'Tiled Merkle Tree Certificates let clients verify inclusion offline in microseconds—about 960 B even at 100M active certificates.',
		more: 'Explore signing thresholds and proof sizes',
		params:
			'The root committee requires 11 of 16 members. The issuing CA and key-derivation committees require 9 of 13. Block finality uses a separate 43-of-64 quorum with monotonic two-second wall slots.'
	},
	race: {
		title: 'Handshake payload simulation',
		sub: 'Compare a sample post-quantum X.509 chain with a Rootance MTC inclusion proof at three scales. Estimates exclude other TLS handshake fields and network variance.',
		scale1k: '1K certs',
		scale1m: '1M certs',
		scale100m: '100M certs',
		play: 'Run simulation',
		replay: 'Replay',
		legacyName: 'Traditional Post-Quantum X.509 Chain (Leaf + Intermediate + SCTs)',
		legacyStat: '~20,000 B · ~14 TCP packets',
		legacyWarn: 'Above the assumed initial window of ten packets',
		legacyDone: 'Chain delivered in 14 packets',
		iw10: 'IW10 (10 pkts)',
		qtnName: 'Rootance Merkle Tree Certificate (MTC Inclusion Proof)',
		qtnStat: (bytes: number, pct: string) => `${bytes} B · 1 single packet (${pct} smaller)`,
		qtnOk: 'Proof alone fits in one packet in this model',
		qtnDone: 'Proof delivered in one packet',
		ready: 'Ready to simulate',
		stalled: 'Stalled at TCP window (waiting for RTT 2)…',
		srDone: (bytes: number) =>
			`Simulation complete: Rootance MTC finished in 1 packet (${bytes} bytes), while traditional post-quantum X.509 required 14 packets and an extra round-trip.`
	},
	arch: {
		title: 'Two paths to trust',
		bTag: 'Track B · Test on Devnet',
		b: 'Apps and AI agents',
		bDesc:
			'Apps pin the Rootance trust anchor directly to verify service credentials, agent identities, confidential keys, and timestamps.',
		keys: 'Identity key derivation',
		time: 'Trusted time & timelocks',
		agent: 'Verifiable app state',
		aTag: 'Track A · Public trust not yet available',
		a: 'Public HTTPS',
		aDesc:
			'Test RFC 8555 ACME v2 issuance, IETF PLANTS MTC proofs, and renewal with a local root. Public browser trust requires separate hardware audits and root program approval.',
		mtc: 'Merkle Tree Certificates',
		aLink: 'Browser roadmap',
		diagram: 'Compare the two trust roots',
		caption:
			'The application root (left, gold) and the browser root (right, silver) share a verifiable ledger while enforcing isolated trust policies.'
	},
	qs: {
		title: 'Run a local devnet',
		lead: 'Use stable Rust, curl, and two terminals to stamp a file with a post-quantum timestamp and verify it offline.',
		build: 'Build the simulator and CLI',
		node: 'Start the local devnet',
		keep: 'In terminal 1, bind strictly to 127.0.0.1:18880 with isolated local development keys.',
		cli: 'Anchor a post-quantum timestamp',
		keys: 'In terminal 2, generate an ML-DSA-65 keypair and anchor the SHA3-256 digest of README.md into a finalized block. The file stays local.',
		proof: 'Verify the timestamp offline',
		valid:
			'Even after stopping the node in terminal 1, offline verification confirms VALID against the pinned consensus key digest.',
		other: 'Workspace checks and protocol acceptance',
		checkHelp: 'Bounded-memory verification from the repository root for 16 GB developer machines.'
	},
	safe: {
		title: 'Security and verification',
		lock: 'Prevent a downgrade with pq_lock',
		lockDesc:
			'After adding an ML-DSA-65 credential, enable pq_lock to permanently reject classical account signatures. Try it below.',
		revoke: 'Priority emergency certificate revocation',
		revokeDesc:
			'Try revoking an ACME X.509 leaf certificate. The request bypasses rate limits and requires no account balance.',
		ledger: 'Replay public issuance records',
		ledgerDesc:
			'Issuance, key rotation, and revocation are sealed in finalized blocks. Any verifier can replay operations and audit the state commitments.'
	},
	cap: {
		caption: 'Core cryptographic services',
		service: 'Capability',
		spec: 'Cryptographic design',
		mtc: 'Merkle Tree Certificates',
		mtcVal: 'IETF PLANTS · < 1 KB offline proof',
		x509: 'Threshold X.509 & ACME v2',
		x509Val: '11/16 Root · 9/13 ICA (ML-DSA-65)',
		vetkd: 'Identity key derivation',
		vetkdVal: 'Offline Module-MP12 PQ-vetKD',
		time: 'Trusted time & timelocks',
		timeVal: 'Verifiable timestamps · Public UTC timelocks',
		custody: 'Master key custody',
		custodyVal: 'Dealerless MPC · Proactive reshare'
	},
	crypto: {
		lockPolicy: 'Account policy',
		modeDual: 'TRANSITION MODE',
		modeLocked: 'PQ-LOCKED',
		btnEs: 'Legacy ES256',
		btnMl: 'ML-DSA-65 + pq_lock',
		lockIdle: 'Enable pq_lock, then try an ES256 signature.',
		lockEngaged:
			'Locked (pq_lock = true)! Now try clicking “Legacy ES256” to test a downgrade attack.',
		lockRejected: 'Blocked: legacy ES256 signature permanently rejected across all paths.',
		lockReset: 'Reset demo',
		revWallet: 'CHANNEL: EMERGENCY PRIORITY · RATE-LIMIT EXEMPT',
		revActive: 'CERT ACTIVE',
		revDoneBadge: 'REVOKED · PRIORITY',
		revStep1: '1. Priority revoke request',
		revStep2: '2. Exempt from rate limit',
		revStep3: '3. Update the issuing CA’s CRL and ARI',
		revBtn: 'Simulate revocation',
		revResetBtn: 'Reset drill',
		revIdle: 'Ready · never blocked by congestion',
		revRunning: 'Executing priority emergency revocation…',
		revComplete: '✓ Revoked in 1 block · CRL and ARI updated',
		auditSummary: 'Cryptography and proof details',
		smtTitle: 'Logarithmic Merkle Proof Scaling (158 B → 960 B)',
		smtDesc: 'Example sizes for inclusion proofs across active certificate scales.',
		smtAxis: 'ACTIVE CERTIFICATES (LOG SCALE)',
		paramsTitle: 'Auditable Lattice Parameters & Verifiable State Commitments',
		paramsDesc:
			'Finalized blocks commit domain-separated state and transparency roots. Bit-security figures below are internal Core-SVP estimates pending external audit:',
		p1: '11-of-16 Root & 9-of-13 ICA; dealerless Profile P2 active MPC with 128 B fixed-frame WAL tombstones.',
		p2: 'Multi-host ML-DSA-65 BFT finality with height-8 Merkle Tree Blocks (MTB) and 30-slot Plonky3 STARK landmarks.',
		p3: '~52 μs offline FO-IBE encryption with RLWE-2048 blinded extraction and MPK-invariant resharing.',
		p4: '58-query Proven Johnson-Bound Plonky3 STARKs for accountable slashing, resharing, and finality proofs.',
		standards: 'IMPLEMENTED STANDARDS'
	},
	road: {
		title: 'Network status',
		ready: 'Available in repository',
		readyDesc:
			'Verify ACME v2, Merkle Tree Certificates, offline Module-MP12 PQ-vetKD, trusted timestamps, and multi-host Simplex BFT locally.',
		next: 'Before public production',
		nextDesc:
			'Independent cryptographic and consensus audits, multi-vantage MPIC validation, and certified HSM ceremonies remain required.',
		browser: 'Browser trust and Chrome policy',
		browserDesc:
			'Track A currently runs in software for testing. Certified FIPS 140-3 Level 3 HSM custody, qualified key-ceremony audits, and Chrome CQRS Mirror-to-CA onboarding remain pending.',
		deadline: '15 March 2027 · Chrome automation requirements',
		day: '1 day remaining',
		days: (n: number) => `${n} days remaining`,
		policyNote:
			'This policy milestone applies to CAs in the Chrome Root Store. Rootance has no scheduled inclusion date.',
		policy: 'Chrome Root Program Policy',
		cqrpPolicy: 'Chrome Quantum-resistant Root Program Policy (MTC)',
		notice:
			'Pre-testnet prototype for development and protocol evaluation only. Do not use for production TLS keys or sensitive secrets.'
	},
	tool: {
		caa: 'DNS CAA generator',
		caaIntro:
			'Enter a test domain to preview its DNS record locally. This tool never sends the domain to a server or changes DNS.',
		guide: 'Domain setup guide',
		home: 'Back to Rootance',
		label: 'Test domain',
		recordLabel: 'CAA record · re-verified within 8 h of ACME finalize',
		wild: 'Wildcard (issuewild)',
		invalid: 'Enter a valid DNS name such as example.com. Use the checkbox for wildcards.',
		hint: 'Keep authorizations for your existing CAs when testing. Listing only rootance.org can prevent your current CA from renewing certificates. Rootance is currently in pre-testnet development.'
	},
	foot: {
		docs: 'Documentation',
		guide: 'User Guide',
		api: 'API Reference',
		acct: 'AccountId Spec',
		project: 'Project',
		github: 'GitHub',
		whitepaper: 'Whitepaper',
		blueprint: 'Blueprint',
		gov: 'Governance',
		tools: 'Developer tools',
		custody: 'Key Custody Guide',
		brand: 'Brand Kit'
	},
	errorPage: {
		notFoundTitle: 'Page not found',
		notFoundBody: 'The requested page does not exist on rootance.org.',
		errorTitle: 'Something went wrong',
		errorBody: 'An unexpected error occurred while rendering this page.',
		homeCta: 'Back to Rootance',
		caaCta: 'DNS CAA generator'
	}
} as const

type Widen<T> = T extends string
	? string
	: T extends (...args: infer A) => string
		? (...args: A) => string
		: T extends Record<string, unknown>
			? { [K in keyof T]: Widen<T[K]> }
			: T

export type Messages = Widen<typeof en>
