export const en = {
	meta: {
		homeTitle: 'Rootance · Decentralized Post-Quantum Threshold Blockchain',
		homeDescription:
			'An open-source post-quantum threshold root-of-trust blockchain. At least 11 of 16 independent staked nodes must agree before the root key signs; permanent-burn single-hop Gas meters capacity and proofs verify offline.',
		caaTitle: 'DNS CAA generator · Rootance',
		caaDescription:
			'Preview a Rootance CAA record for your test domain locally before editing DNS.',
		mtcSandboxTitle: 'MTC Sandbox · Rootance',
		mtcSandboxDescription:
			'Verify a post-quantum Merkle Tree Certificate in your browser, explore its transparency log, and follow a step-by-step ACME runbook. Works offline on a bundled snapshot.'
	},
	a11y: {
		skip: 'Skip to content',
		home: 'Rootance Home',
		lang: 'Language',
		primaryNav: 'Primary',
		mobileNav: 'Mobile navigation',
		quorumGrid: '16 independent root signer shares',
		quorumPlate: 'Root signing simulation',
		raceScale: 'Certificates covered by one landmark',
		smtChart:
			'Inclusion proof size: about 300 bytes for 256 certificates per landmark, 556 bytes for 65,536, 684 bytes for 1 million and 812 bytes for 16.7 million'
	},
	nav: {
		menu: 'Menu',
		close: 'Close',
		why: 'Why',
		scenarios: 'Use cases',
		quickstart: 'Run locally',
		security: 'Security',
		roadmap: 'Status',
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
		stage: 'Pre-testnet prototype · For evaluation only',
		line1: 'Trust a quorum,',
		line2: 'not a key vault.',
		sub: 'Rootance is an open-source post-quantum threshold root-of-trust blockchain. The root key is split across 16 independent staked nodes, requiring finalized consensus authorization and at least 11 shares to sign. Verify certificates, receipts, and timestamps offline.',
		verify: 'Verify a certificate in your browser',
		run: 'Run locally',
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
		lead: 'Moving public trust to post-quantum cryptography raises three problems at once. Rootance solves them together.',
		pqProblem: 'Quantum computers could break today’s RSA and ECDSA signatures.',
		pq: 'Post-quantum signatures',
		pqDesc:
			'The root and issuing CA sign with ML-DSA-65. Merkle Tree Certificates use the smaller ML-DSA-44. NIST standardized both in FIPS 204.',
		sharedProblem: 'A root key kept in one place can be stolen from one place.',
		shared: 'Staked threshold custody',
		sharedDesc:
			'Independent staked nodes each hold one share, sign only finalized blockchain orders, and face attributable slashing on faults. The full key never exists in one vault.',
		compactProblem: 'Post-quantum signatures are large. One certificate chain can reach 15–25 KB.',
		compact: 'Smaller certificates',
		compactDesc:
			'A Merkle Tree Certificate (MTC) replaces the CA signatures with an inclusion proof under 1 KB. The whole certificate is about 2.5 KB.',
		whitepaper: 'Read the whitepaper'
	},
	race: {
		title: 'Certificate size in one handshake',
		sub: 'Complete certificate data only, without other TLS fields. MTC figures are estimates that assume the client already trusts the current landmark. A newly issued, self-contained MTC is about 9–10 KB.',
		scale65k: '65K certs',
		scale1m: '1M certs',
		scale16m: '16.7M certs',
		play: 'Run simulation',
		replay: 'Replay',
		legacyName: 'Post-quantum X.509 chain',
		legacyStat: '~20,000 B · 14 TCP packets',
		legacyWarn: 'Exceeds the initial window of 10 packets',
		legacyDone: 'Delivered in 14 packets, 2 round trips',
		iw10: 'Initial window: 10',
		mtcName: 'Rootance Merkle Tree Certificate',
		mtcStat: (bytes: string, pct: number) => `~${bytes} B · 2 TCP packets · ${pct}% smaller`,
		mtcOk: (proof: number) => `Includes a ~${proof} B inclusion proof`,
		mtcDone: 'Delivered in 2 packets, 1 round trip',
		ready: 'Ready',
		stalled: 'Window full, waiting for the next round trip…',
		srDone: (bytes: string) =>
			`Simulation complete. The Rootance certificate needs about ${bytes} bytes in 2 packets. The post-quantum X.509 chain needs 14 packets and an extra round trip.`
	},
	arch: {
		title: 'Two paths to trust',
		lead: 'Both roots anchor on one verifiable PoS-BFT blockchain while enforcing isolated trust policies.',
		ledger: 'Shared PoS-BFT blockchain',
		bTag: 'Track B',
		bStatus: 'Works on a local devnet',
		b: 'Apps and AI agents',
		bDesc:
			'Apps pin the sovereign Rootance blockchain root directly—verifying service identities, agent credentials, and timestamps offline via consensus and staked quorums.',
		bExample:
			'Example: encrypt a bootstrap secret for a server before it goes online. The server can decrypt it only after its operator proves control of the domain.',
		keys: 'Threshold key derivation',
		time: 'Trusted time',
		agent: 'Verifiable records',
		aTag: 'Track A',
		aStatus: 'Not trusted by browsers yet',
		a: 'Public HTTPS',
		aDesc:
			'Consensus hard-codes ACME v2, CA/B Baseline, and Merkle Tree Certificate rules from Genesis; a zero-privilege legal compliance interface bridges future HSM audits and browser root programs.',
		mtc: 'Merkle Tree Certificates',
		aLink: 'Browser trust status'
	},
	qs: {
		title: 'Run it locally',
		lead: 'You need stable Rust, curl and two terminals. You will stamp a file with a post-quantum timestamp, then verify it offline.',
		build: 'Build the simulator and CLI',
		node: 'Start the local devnet',
		keep: 'In terminal 1, start the node. It listens only on 127.0.0.1:18880 and uses isolated development keys.',
		cli: 'Create a post-quantum timestamp',
		keys: 'In terminal 2, generate an ML-DSA-65 key and record the SHA3-256 digest of README.md in a finalized block. The file stays on your machine.',
		proof: 'Verify the timestamp offline',
		valid:
			'Stop the node in terminal 1 first if you like. The verifier still reports VALID, using the consensus key digest you saved.',
		other: 'Workspace checks and protocol acceptance',
		checkHelp: 'Run from the repository root. Memory use is bounded for 16 GB machines.'
	},
	safe: {
		title: 'Security and verification',
		quorums: 'How many nodes must agree',
		root: 'Root CA',
		issuing: 'Issuing CA and key derivation',
		finality: 'Block finality',
		of: (t: number, n: number) => `${t} of ${n}`,
		lock: 'Block algorithm downgrades',
		lockDesc:
			'Once an account holds an ML-DSA-65 credential, pq_lock permanently rejects its older ES256 signatures. Enable it, then try to sign the old way.',
		revoke: '0-Gas emergency revocation',
		revokeDesc:
			'Revocation is prepaid at issuance (0 Gas) and takes a rate-limit-exempt priority path. Try it on a sample certificate.',
		ledger: 'Block replay & stake slashing',
		ledgerDesc:
			'Issuance, derivation, and revocation settle in finalized blocks; permanently burned RTA mints single-hop Gas while fraud proofs slash faulty stake.'
	},
	cap: {
		caption: 'Core cryptographic services',
		service: 'Capability',
		spec: 'Cryptographic design',
		mtc: 'Merkle Tree Certificates (MTC)',
		mtcVal: 'IETF PLANTS · Landmark proof < 1 KB',
		x509: 'Post-quantum threshold CA',
		x509Val: 'ACME v2 · Threshold ML-DSA · 11/16 root · 9/13 issuing CA',
		tkd: 'Threshold key derivation (PQ-TKD)',
		tkdVal: 'Module-MP12 · Offline encryption',
		time: 'Trusted time',
		timeVal: 'Verifiable timestamps · Public UTC timelocks',
		custody: 'Key custody & stake security',
		custodyVal: 'Dealerless MPC · Proactive resharing · Per-source RTA slashing'
	},
	crypto: {
		lockPolicy: 'Account policy',
		modeDual: 'Transition mode',
		modeLocked: 'PQ locked',
		btnEs: 'Sign with ES256',
		btnMl: 'Enable pq_lock',
		lockIdle: 'Enable pq_lock, then try an ES256 signature.',
		lockEngaged: 'pq_lock is on. Now try to sign with ES256.',
		lockRejected: 'Blocked. ES256 signatures are permanently rejected.',
		lockReset: 'Reset demo',
		revWallet: '0-Gas priority lane',
		revActive: 'Certificate active',
		revDoneBadge: 'Revoked',
		revStep1: '1. Submit the revocation',
		revStep2: '2. Skip the rate limit',
		revStep3: '3. Update the issuing CA’s CRL and ARI',
		revBtn: 'Simulate revocation',
		revResetBtn: 'Reset demo',
		revIdle: 'Ready',
		revRunning: 'Revoking…',
		revComplete: 'Revoked in one block. CRL and ARI updated.',
		auditSummary: 'Cryptography and proof details',
		smtTitle: 'Inclusion proof size',
		smtDesc:
			'A proof grows by only 32 B each time the number of certificates under one landmark doubles.',
		smtAxis: 'CERTIFICATES PER LANDMARK',
		paramsTitle: 'Parameters and state commitments',
		paramsDesc:
			'Finalized blocks commit domain-separated state and transparency roots. Bit-security figures are internal Core-SVP estimates that await an external audit.',
		p1: '11-of-16 Root & 9-of-13 ICA; dealerless Profile P2 active MPC with 128 B fixed-frame WAL tombstones.',
		p2: 'Multi-host ML-DSA PoS-BFT finality, height-8 Merkle Tree Blocks (MTB), single-hop RTA→Gas burn, and 5-pool settlement.',
		p3: '~52 μs offline FO-IBE encryption with RLWE-2048 blinded extraction and MPK-invariant resharing.',
		p4: '58-query Proven Johnson-Bound Plonky3 STARKs for accountable slashing, resharing, and finality proofs.',
		standards: 'IMPLEMENTED STANDARDS'
	},
	road: {
		title: 'Project status',
		ready: 'Available in the repository',
		readyItems: [
			'Post-quantum threshold CA over ACME v2',
			'Merkle Tree Certificates, verifiable in a browser',
			'Threshold key derivation (PQ-TKD)',
			'Trusted timestamps and public timelocks',
			'Multi-host PoS-BFT blockchain and RTA staking engine'
		],
		next: 'Required before production',
		nextItems: [
			'Public testnet launch and full cross-host acceptance',
			'Independent cryptographic and consensus audits',
			'Domain validation from multiple network locations (MPIC)',
			'Key ceremonies on certified HSMs',
			'Browser root program approval'
		],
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
			'Rootance is a pre-testnet prototype for development and evaluation. Do not use it for production TLS keys or sensitive secrets.'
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
		eyebrow: 'MTC Sandbox · IETF PLANTS',
		title: 'Merkle Tree Certificates Sandbox',
		lead: 'Verify a post-quantum ML-DSA-44 Merkle Tree Certificate in your browser, explore the C2SP log behind it, or follow the ACME runbook. When a testnet or local devnet is connected, you can also issue certificates without a domain.',
		noticeLabel: 'Evaluation only',
		caveat:
			'Rootance has not launched its public testnet. Browsers do not trust certificates issued here. Chrome CQRP inclusion still requires certified FIPS 140-3 Level 3 HSM custody and independent audits.',
		modeLive: 'Testnet connected',
		modeLocal: 'Local devnet',
		modeOffline: 'Bundled snapshot',
		offlineBanner:
			'You are viewing a snapshot exported from Rootance, because no testnet is connected. Its ML-DSA-44 signatures and proofs are real, and your browser checks them itself.',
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
				'Live browser issuance requires an active connection to testnet.rootance.net (or a local devnet configured via MTC_TESTNET_ORIGIN). The sandbox is currently showing the bundled snapshot; you can still run the 12-step Verifier and Log Explorer on the real bundled ML-DSA-44 samples.',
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
	: T extends readonly string[]
		? readonly string[]
		: T extends (...args: infer A) => string
			? (...args: A) => string
			: T extends Record<string, unknown>
				? { [K in keyof T]: Widen<T[K]> }
				: T

export type Messages = Widen<typeof en>
