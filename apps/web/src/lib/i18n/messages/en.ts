export const en = {
	meta: {
		homeTitle: 'Rootance · Decentralized Post-Quantum Root of Trust',
		homeDescription:
			'Building a decentralized root of trust for the digital world. Post-quantum threshold CA, Merkle Tree Certificates, threshold key derivation & trusted time.',
		caaTitle: 'DNS CAA generator · Rootance',
		caaDescription:
			'Preview a Rootance CAA record for your test domain locally before editing DNS.',
		mtcSandboxTitle: 'MTC Testnet Sandbox · Rootance',
		mtcSandboxDescription:
			'Interactive Merkle Tree Certificates (IETF PLANTS) testnet sandbox for testnet.rootance.net: personalized ACME CLI runbook, live C2SP tile log explorer, 12-step browser ML-DSA-44 verifier, and instant Track B issuance playground.'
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
		caa: 'CAA Tool',
		sandbox: 'MTC Sandbox'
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
		copyCtxCmd: ' command',
		copyCtxUrl: ' URL',
		copyCtxPem: ' PEM certificate',
		close: 'Close'
	},
	hero: {
		stage: 'Pre-Testnet Prototype · Testing only',
		line1: 'Trust a quorum,',
		line2: 'not a key vault.',
		sub: 'Building a decentralized root of trust for the digital world. Rootance delivers a post-quantum threshold CA, Merkle Tree Certificates, threshold key derivation, and trusted time—requiring at least 11 of 16 independent nodes to sign with the root key.',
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
		keys: 'Threshold key derivation',
		time: 'Trusted time',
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
		mtc: 'Merkle Tree Certificates (MTC)',
		mtcVal: 'IETF PLANTS · < 1 KB offline proof',
		x509: 'Post-quantum threshold CA',
		x509Val: 'ACME v2 · 11/16 Root & 9/13 ICA (ML-DSA-65)',
		tkd: 'Threshold key derivation (PQ-TKD)',
		tkdVal: 'Offline Module-MP12 PQ-TKD',
		time: 'Trusted time',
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
			'Verify the post-quantum threshold CA (ACME v2), Merkle Tree Certificates, offline Module-MP12 threshold key derivation (PQ-TKD), trusted time, and multi-host Simplex BFT locally.',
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
		missionLabel: 'Mission',
		mission: 'To build a verifiable, decentralized root of trust for the digital world.',
		visionLabel: 'Vision',
		vision: 'A resilient digital future for humanity, anchored in open and verifiable trust.',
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
		caaCta: 'DNS CAA generator',
		sandboxCta: 'MTC Sandbox'
	},
	sandbox: {
		eyebrow: 'Testnet Sandbox · IETF PLANTS MTC',
		title: 'Merkle Tree Certificates Sandbox',
		lead: 'Issue, inspect, and verify post-quantum ML-DSA-44 Merkle Tree Certificates against the Rootance testnet. Explore live C2SP height-8 tiles, verify 12-step inclusion proofs in your browser, or run an instant zero-domain Track B issuance.',
		caveat:
			'Testnet & evaluation environment only. Certificates issued here are not trusted by production browsers—public Chrome CQRP inclusion requires certified FIPS 140-3 Level 3 HSM custody and independent audits.',
		modeLive: 'Testnet Live',
		modeLocal: 'Local Devnet',
		modeOffline: 'Offline Preview Snapshot',
		offlineBanner:
			'Could not reach testnet.rootance.net right now—showing a real cryptographically verifiable ML-DSA-44 snapshot exported from Rootance. Every 12-step verifier and tile check below still runs live in your browser.',
		refresh: 'Refresh',
		refreshing: 'Refreshing…',
		trackLabel: 'MTC Trust Track',
		trackA: 'Track A · Public HTTPS',
		trackB: 'Track B · Apps & AI Agents',
		trackATag: '56555.1 · pure serverAuth',
		trackBTag: '56555.2 · mTLS & URI SANs',
		statLog: 'Active Log',
		statTreeSize: 'Tree Size',
		statLandmark: 'Latest Landmark',
		statMirrors: 'Cosigner Quorum',
		statRevoked: 'Revoked',
		statLeafAlg: 'MTC Leaf & Cosigner Alg',
		artifactsTitle: 'Pinned Testnet Endpoints & Trust Artifacts',
		acmeDirectory: 'ACME Directory',
		caPem: 'Unsigned CA (ca.pem)',
		cosignersJson: 'cosigners.json',
		checkpointNote: 'C2SP checkpoint',
		landmarksTxt: 'landmarks',
		download: 'Download',
		tabsAria: 'MTC Sandbox workspaces',
		tabRunbook: 'ACME & CLI Runbook',
		tabExplorer: 'Live Log & Tiles',
		tabVerifier: '12-Step Verifier',
		tabPlayground: 'Browser Issuance',
		runbook: {
			tocTitle: 'On this page',
			tocOverview: 'How MTC issuance works',
			tocPrereqs: 'Before you start',
			tocCsr: 'Generate ML-DSA-44 CSR',
			tocIssue: 'Issue Standalone MTC',
			tocLandmark: 'Upgrade to Landmark MTC',
			tocVerify: 'Inspect & 12-step verify',
			tocRevoke: 'Revoke & ARI renewal',
			tocMatrix: 'Support matrix',
			tocTroubleshoot: 'Troubleshooting',
			clientLabel: 'ACME Client',
			profileLabel: 'Certificate Profile',
			challengeLabel: 'Validation Mode',
			endpointLabel: 'Target Endpoint',
			endpointTestnet: 'Public Testnet (testnet.rootance.net)',
			endpointLocal: 'Local Devnet (127.0.0.1:18880)',
			personalizeTitle: 'Personalize commands',
			domainLabel: 'Domain',
			domainHint: 'DNS name (use *.example.com with DNS-01)',
			domainError: 'Error: Enter a valid DNS name such as demo.example.com.',
			emailLabel: 'Contact email',
			emailHint: 'Used for ACME registration',
			emailError: 'Error: Enter an email address like dev@example.com.',
			uriLabel: 'Track B URI SAN',
			uriHint: 'Account-scoped rta://<AccountId>/... needs no DNS challenge',
			uriError: 'Error: Enter a URI with a scheme such as rta://<AccountId>/agent.',
			s1Title: '1. How Rootance MTC issuance works',
			s1Body:
				'Instead of signing each leaf with a bulky post-quantum CA chain, Rootance appends your ML-DSA-44 leaf into a height-8 SHA-256 Merkle tree co-signed by the CA and independent external Mirror Cosigners. You receive an instant Standalone MTC immediately, then upgrade to a 0-signature Landmark-Relative MTC (< 1 KB proof) as soon as the next Landmark covers your entry.',
			stageOrder: 'Order',
			stageOrderSub: 't = 0 · RFC 8555',
			stageChallenge: 'Validate',
			stageChallengeSub: '9/13 dACME + CAA',
			stageSeal: 'Append & Seal',
			stageSealSub: 'Single block + tile',
			stageStandalone: 'Standalone MTC',
			stageStandaloneSub: 'Instant · CA + Mirrors',
			stageLandmark: 'Landmark MTC',
			stageLandmarkSub: 'Optional · 0-sig < 1 KB',
			s2Title: '2. Before you start',
			s2CaaNote:
				'Track A & DNS orders require an RFC 8659 CAA check authorizing rootance.org within 8 hours of finalize:',
			s2OpenCaa: 'Open DNS CAA generator',
			s2KeyNote:
				'MTC subscriber certificates use FIPS 204 ML-DSA-44 (OID 2.16.840.1.101.3.4.3.17, 1,312 B public key). Use an ML-DSA-65 or ES256 ACME account and a client that can request the selected profile with an external CSR.',
			s3Title: '3. Install client & generate an ML-DSA-44 CSR',
			s3InstallLabel: 'Client installation',
			s3CsrLabel: 'ML-DSA-44 key & PKCS#10 CSR (OpenSSL 3.5+)',
			s4Title: '4. Issue a Standalone MTC',
			s4Pitfall:
				'Serve only the leaf MTC PEM (do not append the unsigned RFC 9925 CA certificate into fullchain.pem, and always pass --no-bundle in lego).',
			s5Title: '5. Upgrade to a 0-signature Landmark MTC (202 → 200)',
			s5Body:
				'Unlike ACME servers that require signed POST-as-GET scripts for alternate certificates, Rootance serves the Landmark-Relative MTC over public GET on /acme/cert/{id}/landmark and /pki/mtc/{track}/cert/{serial}?landmark=1. Poll until HTTP 202 Accepted transitions to HTTP 200 OK.',
			s6Title: '6. Inspect & run 12-step offline verification',
			s6OpenVerifier: 'Verify a live sample in browser',
			s7Title: '7. Priority revocation & RFC 9773 ARI renewal',
			s7Body:
				'Revocations run on an unthrottled priority channel (accepting either your ACME account key or the certificate’s own ML-DSA-44 key), update CA-signed cosigners.json immediately, and shift GET /acme/renewal-info/{certID} to an immediate renewal window.',
			matrixTitle: 'Support matrix',
			matrixColFeature: 'Capability',
			matrixColStatus: 'Testnet Status',
			matrixColNotes: 'Notes',
			troubleTitle: 'Troubleshooting'
		},
		explorer: {
			title: 'Live C2SP Transparency Log & Tile Explorer',
			lead: 'Inspect the signed-note checkpoint, verify every CA and Mirror Cosigner ML-DSA-44 signature in your browser, visualize Landmark coverage, decode height-8 entry tiles, and verify RFC 9162 consistency proofs.',
			checkpointTitle: 'C2SP Signed-Note Checkpoint & Cosigner Signatures',
			verifyCheckpointBtn: 'Verify signatures in browser',
			verifying: 'Verifying…',
			quorumMet: 'Quorum verified',
			quorumUnmet: 'Quorum incomplete',
			rawNote: 'Raw signed-note',
			landmarkBarTitle: 'Landmark Coverage Map',
			landmarkCovered: 'Covered by active Landmarks (0-sig eligible)',
			landmarkUncovered: 'Uncovered tail (Standalone until next Landmark)',
			noLandmarksYet: 'No landmarks promoted yet on this log generation.',
			consistencyTitle: 'Append-Only Consistency Proof Verifier',
			consistencyOld: 'Old tree size',
			consistencyNew: 'New tree size',
			consistencyBtn: 'Fetch & verify consistency proof',
			consistencyOk: 'Append-only consistency cryptographically verified via WebCrypto SHA-256.',
			consistencyFail: 'Consistency proof verification failed.',
			lookupTitle: 'Certificate & Leaf Entry Inspector',
			lookupHint: 'Enter a 16-hex MTC serial or choose a recent leaf from the height-8 entry tile',
			lookupSerialLabel: '16-hex serial number',
			lookupError: 'Error: Enter exactly 16 hexadecimal characters (e.g. 0001000000000000).',
			lookupBtn: 'Fetch certificate pair',
			recentEntriesTitle: 'Recent entries from C2SP tile',
			loadEntriesBtn: 'Load latest entry tile',
			sendToVerifier: 'Open in 12-step verifier',
			standaloneLabel: 'Standalone MTC',
			landmarkLabel: 'Landmark-Relative MTC',
			pendingLandmark: 'HTTP 202 · Awaiting next Landmark',
			sizeCompare: 'Byte-size comparison (Standalone vs Landmark)'
		},
		verifier: {
			title: '12-Step Clock-Anchored PLANTS MTC Verifier',
			lead: 'Your certificate stays in the browser. A Web Worker verifies signatures and inclusion proofs. For live Landmarks it fetches the public checkpoint and consistency proof for the matching log range as needed.',
			loadStandalone: 'Load Track A Standalone sample',
			loadLandmark: 'Load 0-sig Landmark sample',
			loadTrackB: 'Load Track B ML-DSA-44 sample',
			certLabel: 'MTC Certificate PEM',
			certHint: 'Paste an X.509v3 id-alg-mtcProof PEM (or drop a .pem file)',
			customPinsSummary: 'Pinned trust anchor (ca.pem & cosigners.json)',
			tamperTitle: 'Interactive Tamper & Edge-Case Drills',
			tamperExpired: 'Simulate expired wall clock (+24h past notAfter)',
			tamperSan: 'Flip 1 bit inside SAN extension',
			tamperRevoked: 'Simulate revoked serial in cosigners.json',
			verifyBtn: 'Run 12-step verification',
			resultValid: 'VALID',
			resultInvalid: 'REJECTED',
			modeLandmark: 'Landmark-Relative (0 leaf signatures)',
			modeStandalone: 'Standalone Cosigned (CA + independent Mirrors)',
			metricTime: 'Verify time',
			metricDer: 'Cert DER',
			metricProof: 'MTCProof',
			metricSigs: 'Leaf ML-DSA-44 checks',
			inclusionPathTitle: 'Verified SHA-256 Merkle Inclusion Path',
			stepsTitle: '12-Step Audit Breakdown'
		},
		playground: {
			title: 'Instant Track B Browser Issuance Playground',
			lead: 'No domain or port 80 required. Rootance Track B supports account-scoped URI SANs (rta://<AccountId>/<label>) that skip HTTP-01/DNS-01 challenges. Your browser generates an ephemeral ML-DSA-65 account key and ML-DSA-44 leaf key inside a Web Worker, runs real RFC 8555 ACME v2 against the testnet, and lets you inspect or revoke the issued certificate live.',
			disabledNotice:
				'Browser issuance is disabled or the required EAB sponsor is unavailable. Log inspection and verification are still available.',
			offlineNotice:
				'Live browser issuance requires an active connection to testnet.rootance.net (or a local devnet configured via MTC_TESTNET_ORIGIN). Right now the sandbox is in Offline Preview mode; you can still run the 12-step Verifier and Log Explorer on the real bundled ML-DSA-44 samples.',
			labelInput: 'Workload / Agent label',
			labelHint: 'Appended to rta://<AccountId>/<label> (lowercase letters, digits, hyphens)',
			labelError: 'Error: Use 1–40 characters: lowercase letters, digits, hyphens, or underscores.',
			profileLabel: 'Track B MTC Profile',
			issueBtn: 'Issue live Track B ML-DSA-44 MTC',
			issuing: 'Running ACME v2 flow…',
			pollLandmarkBtn: 'Poll Landmark upgrade (202 → 200)',
			polling: 'Polling…',
			revokeBtn: 'Self-revoke with ML-DSA-44 leaf key',
			revoking: 'Revoking…',
			openInVerifierBtn: 'Verify issued MTC (12 steps)',
			downloadPem: 'Download PEM',
			traceTitle: 'Live Wire-Level ACME v2 Trace',
			keysNote:
				'Ephemeral private keys stay inside your browser Web Worker and are discarded on page reload.'
		}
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
