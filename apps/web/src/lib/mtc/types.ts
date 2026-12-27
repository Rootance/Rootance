export type MtcTrackSlug = 'track-a' | 'track-b'

export type SandboxConnectionMode = 'live' | 'local' | 'offline-snapshot'

export interface MtcMirrorCosigner {
	cosignerIdRelOidHex: string
	operatorOrg: string
	alg: string
	publicKeyHex: string
}

export interface MtcLandmarkSubtree {
	logNumber: number
	landmarkNumber: number
	start: number
	end: number
	subtreeHashHex: string
	expiryUnix: number
}

export interface MtcRetiredSerialRange {
	startInclusive: number | string
	endInclusive: number | string
}

export interface MtcCosignersStatus {
	track: MtcTrackSlug
	caIdRelOidHex: string
	caCosignerPublicKeyHex: string
	minActiveLogNumber: number
	activeGenerationsCount: number
	currentLogNumber: number
	treeSize: number
	rootHashHex: string
	mirrorCosigners: MtcMirrorCosigner[]
	activeLandmarkSubtrees: MtcLandmarkSubtree[]
	revokedSerials: Array<number | string>
	retiredSerialRanges: MtcRetiredSerialRange[]
	statusIssuedAtUnix: number
	statusExpiresAtUnix: number
	statusSignatureHex: string
}

export interface MtcTrackOverview {
	track: MtcTrackSlug
	caIdDotted: string
	logNumber: number
	minActiveLogNumber: number
	activeGenerationsCount: number
	treeSize: number
	rootHashHex: string
	latestLandmark: number
	revokedCount: number
	cosigners: MtcCosignersStatus
	caPem: string
	checkpointText: string | null
	landmarksText: string | null
}

export interface MtcDirectorySummary {
	url: string
	chainId: string | null
	caaIdentities: string[]
	externalAccountRequired: boolean
	supportedAccountJwsAlgs: string[]
	supportedChallenges: string[]
	mtcLeafSignatureSuite: string | null
	mtcCosignerSignatureSuite: string | null
	profiles: Record<string, string>
}

export interface MtcSandboxOverview {
	mode: SandboxConnectionMode
	upstreamOrigin: string
	publicTestnetOrigin: string
	fetchedAtUnix: number
	mtcWindowId: number
	ctMmbRootHex: string
	browserIssuanceEnabled: boolean
	errorNote: string | null
	directory: MtcDirectorySummary
	tracks: Record<MtcTrackSlug, MtcTrackOverview>
}

export interface ParsedC2spSignature {
	signerName: string
	keyIdHex: string
	timestampUnix: number
	signatureBytes: Uint8Array
	rawLine: string
}

export interface ParsedC2spCheckpoint {
	origin: string
	treeSize: bigint
	rootHashHex: string
	rootHashBytes: Uint8Array
	signatures: ParsedC2spSignature[]
}

export interface VerifiedC2spSignature extends ParsedC2spSignature {
	role: 'ca' | 'mirror' | 'unknown'
	operatorOrg: string | null
	keyIdMatches: boolean
	signatureValid: boolean
	skewSecondsFromCa: number | null
	detail: string
}

export interface ParsedLandmarkLine {
	landmarkNumber: number
	treeSize: number
	expiryUnix: number
}

export interface ParsedC2spLandmarks {
	latestLandmarkNumber: number
	entries: ParsedLandmarkLine[]
}

export interface DecodedSanList {
	dns: string[]
	ips: string[]
	uris: string[]
	emails: string[]
}

export interface DecodedMtcLogEntry {
	index: number
	serialHex: string
	entryType: number
	isNull: boolean
	issuerCaIdDotted: string | null
	notBeforeUnix: number | null
	notAfterUnix: number | null
	commonName: string | null
	sans: DecodedSanList
	ekuOids: string[]
	spkiAlgOid: string | null
	spkiAlgName: string | null
	spkiSha256Hex: string | null
	rawByteLength: number
}

export type VerifyStepStatus = 'pass' | 'fail' | 'skip' | 'warn'

export interface MtcVerifyStepResult {
	step: number
	id: string
	status: VerifyStepStatus
	summary: string
	detail?: string
}

export interface MtcTamperOptions {
	expiredClock?: boolean
	flipSanBit?: boolean
	simulateRevoked?: boolean
	customNowUnix?: number | null
}

export interface MtcVerificationReport {
	valid: boolean
	mode: 'landmark-relative' | 'standalone-cosigned' | 'failed'
	track: MtcTrackSlug | null
	durationMs: number
	certDerBytes: number
	proofBytes: number
	inclusionHashCount: number
	signatureCount: number
	asymmetricSignaturesVerified: number
	serialHex: string | null
	logNumber: number | null
	entryIndex: number | null
	issuerCaIdDotted: string | null
	subjectSpkiAlg: string | null
	notBeforeUnix: number | null
	notAfterUnix: number | null
	sans: DecodedSanList
	ekuOids: string[]
	subtreeStart: number | null
	subtreeEnd: number | null
	entryHashHex: string | null
	subtreeHashHex: string | null
	inclusionSteps: Array<{ level: number; side: 'left' | 'right'; siblingHex: string }>
	landmarkNumber: number | null
	verifiedMirrorOrgs: string[]
	caCosignerVerified: boolean
	revocationStatusVerified: boolean
	errorCode: string | null
	errorMessage: string | null
	steps: MtcVerifyStepResult[]
}

export interface ConsistencyStepTrace {
	index: number
	siblingHex: string
	op: 'left' | 'right' | 'init'
}

export interface ConsistencyVerificationResult {
	valid: boolean
	oldSize: number
	newSize: number
	proofHashCount: number
	computedOldRootHex: string | null
	computedNewRootHex: string | null
	error: string | null
	steps: ConsistencyStepTrace[]
}

export interface AcmeTraceStep {
	id: string
	step: string
	method: string
	path: string
	status: number
	durationMs: number
	replayNonce?: string | null
	location?: string | null
	link?: string | null
	retryAfter?: string | null
	landmarkNumber?: string | null
	summary: string
	responsePreview?: string
}
