import {
	base64ToBytes,
	bytesEqual,
	bytesToHex,
	concatBytes,
	hexToBytes,
	readU16be,
	readU24be,
	readU48be,
	readU64be,
	u16be,
	u32be,
	u64be,
	u64ToSerialHex,
	utf8Decode,
	utf8Encode
} from './bytes'
import {
	DER_ALG_ID_UNSIGNED_RFC9925,
	DerReader,
	ML_DSA_44_PK_BYTES,
	ML_DSA_65_PK_BYTES,
	OID_EXT_BASIC_CONSTRAINTS,
	OID_EXT_C2SP_MTC_LOG_PREFIX,
	OID_EXT_EKU,
	OID_EXT_KEY_USAGE,
	OID_EXT_MTC_CA_SHA256,
	OID_EXT_SAN,
	OID_EXT_SKI,
	OID_ML_DSA_44,
	OID_ML_DSA_65,
	decodeRelativeOidArcs,
	encodeRelativeOidArcs,
	oidBytesToDotted,
	parseCommonNameFromDn,
	parseDerPositiveU64,
	parseEkuExtension,
	parseSanExtension,
	parseTrustAnchorDn,
	parseValiditySeq,
	parseX509ExtensionSeq,
	spkiAlgOidToName,
	validateDerBitString
} from './der'
import { isValidSubtree, sha256 } from './merkle'
import type {
	DecodedMtcLogEntry,
	DecodedSanList,
	MtcCosignersStatus,
	MtcTrackSlug,
	ParsedC2spCheckpoint,
	ParsedC2spLandmarks,
	ParsedC2spSignature
} from './types'

export const QTN_DEFAULT_PEN = 56_555
export const MTC_MIN_SERIAL = 1n << 48n
export const TRACK_A_MAX_LOG_NUMBER = 0x8000
export const TRACK_B_MIN_LOG_NUMBER = 0x8001
export const MTC_TILE_WIDTH = 256
export const TRACK_A_MAX_LIFETIME_SECS = 47 * 86_400
export const TRACK_B_MAX_LIFETIME_SECS = 90 * 86_400
export const COSIGNED_SUBTREE_LABEL_V1 = utf8Encode('subtree/v1\n\0')
export const MTC_REVOCATION_STATUS_SIG_LABEL = utf8Encode('QTN-MTC-REVOCATION-STATUS-V3\n\0')
export const MTC_PEN_ORIGIN_PREFIX = 'oid/1.3.6.1.4.1.'
export const C2SP_NOTE_TYPE_ML_DSA_44 = 0x06
export const C2SP_NOTE_TYPE_ML_DSA_65 = 0x65

export function compareCosignerIds(a: Uint8Array, b: Uint8Array): number {
	if (a.length !== b.length) return a.length - b.length
	for (let i = 0; i < a.length; i += 1) {
		if (a[i] !== b[i]) return a[i] - b[i]
	}
	return 0
}

export function trustAnchorBytesToDotted(relOid: Uint8Array): string {
	return decodeRelativeOidArcs(relOid)
		.map((a) => a.toString())
		.join('.')
}

export function trustAnchorBytesToOrigin(relOid: Uint8Array): string {
	return `${MTC_PEN_ORIGIN_PREFIX}${trustAnchorBytesToDotted(relOid)}`
}

export function issuanceLogIdBytes(caIdRelOid: Uint8Array, logNumber: number): Uint8Array {
	const arcs = decodeRelativeOidArcs(caIdRelOid)
	return encodeRelativeOidArcs([...arcs, 0n, BigInt(logNumber)])
}

export function decodeMtcSerial(serial: bigint): { logNumber: number; index: bigint } {
	if (serial < MTC_MIN_SERIAL) {
		throw new Error('SERIAL_BELOW_MTC_MIN_SERIAL')
	}
	const logNumber = Number(serial >> 48n)
	const index = serial & ((1n << 48n) - 1n)
	return { logNumber, index }
}

export function encodeMtcSerial(logNumber: number, index: bigint): bigint {
	return (BigInt(logNumber) << 48n) | index
}

export function trackAllowsLogNumber(track: MtcTrackSlug, logNumber: number): boolean {
	if (track === 'track-a') return logNumber >= 1 && logNumber <= TRACK_A_MAX_LOG_NUMBER
	return logNumber >= TRACK_B_MIN_LOG_NUMBER && logNumber <= 0xffff
}

export function inferTrackFromLogNumber(logNumber: number): MtcTrackSlug | null {
	if (logNumber >= 1 && logNumber <= TRACK_A_MAX_LOG_NUMBER) return 'track-a'
	if (logNumber >= TRACK_B_MIN_LOG_NUMBER && logNumber <= 0xffff) return 'track-b'
	return null
}

export interface ParsedMtcCaCertificate {
	caIdBytes: Uint8Array
	caIdDotted: string
	cosignerAlg: 'ML-DSA-44' | 'ML-DSA-65'
	cosignerPublicKey: Uint8Array
	minSerial: bigint
	maxSerial: bigint
	notBeforeUnix: number
	notAfterUnix: number
	logPrefixUrls: string[]
}

export function parseUnsignedMtcCaCertificateDer(certDer: Uint8Array): ParsedMtcCaCertificate {
	const top = new DerReader(certDer)
	const certSeq = top.expectTag(0x30)
	if (!top.isEmpty) throw new Error('TRAILING_BYTES_IN_CA_CERTIFICATE')
	const cr = new DerReader(certSeq.value)
	const tbsBody = cr.expectTag(0x30)
	const outerAlg = cr.expectTag(0x30)
	const sigBitStr = cr.expectTag(0x03)
	if (!cr.isEmpty) throw new Error('EXTRA_FIELDS_IN_CA_CERTIFICATE')
	if (!bytesEqual(outerAlg.full, DER_ALG_ID_UNSIGNED_RFC9925)) {
		throw new Error('CA_CERT_OUTER_ALG_MUST_BE_RFC9925_UNSIGNED')
	}
	if (sigBitStr.value.length !== 1 || sigBitStr.value[0] !== 0x00) {
		throw new Error('CA_CERT_RFC9925_SIGNATURE_VALUE_MUST_BE_EMPTY')
	}

	const tr = new DerReader(tbsBody.value)
	const ver = tr.expectTag(0xa0)
	if (!bytesEqual(ver.value, new Uint8Array([0x02, 0x01, 0x02]))) {
		throw new Error('CA_CERT_MUST_BE_X509_V3')
	}
	parseDerPositiveU64(tr.expectTag(0x02).value)
	const innerAlg = tr.expectTag(0x30)
	if (!bytesEqual(innerAlg.full, DER_ALG_ID_UNSIGNED_RFC9925)) {
		throw new Error('CA_CERT_INNER_ALG_MUST_BE_RFC9925_UNSIGNED')
	}
	tr.expectTag(0x30) // issuer
	const { notBeforeUnix, notAfterUnix } = parseValiditySeq(tr.expectTag(0x30).value)
	const caIdBytes = parseTrustAnchorDn(tr.expectTag(0x30).value)

	const spkiBody = tr.expectTag(0x30).value
	const spkiR = new DerReader(spkiBody)
	const algSeq = spkiR.expectTag(0x30).value
	const algR = new DerReader(algSeq)
	const algOid = algR.expectTag(0x06).value
	if (!algR.isEmpty) throw new Error('COSIGNER_SPKI_PARAMS_MUST_BE_ABSENT')
	const cosignerAlg: 'ML-DSA-44' | 'ML-DSA-65' = bytesEqual(algOid, OID_ML_DSA_44)
		? 'ML-DSA-44'
		: bytesEqual(algOid, OID_ML_DSA_65)
			? 'ML-DSA-65'
			: (() => {
					throw new Error('UNSUPPORTED_COSIGNER_ALG_OID')
				})()
	const bs = spkiR.expectTag(0x03).value
	const cosignerPublicKey = validateDerBitString(bs)
	const expectedLen = cosignerAlg === 'ML-DSA-44' ? ML_DSA_44_PK_BYTES : ML_DSA_65_PK_BYTES
	if (cosignerPublicKey.length !== expectedLen) {
		throw new Error('INVALID_COSIGNER_SPKI_PUBLIC_KEY_LENGTH')
	}

	const extsExplicit = tr.expectTag(0xa3)
	if (!tr.isEmpty) throw new Error('TRAILING_FIELDS_IN_CA_TBS')
	const erOuter = new DerReader(extsExplicit.value)
	const extsSeq = erOuter.expectTag(0x30)
	if (!erOuter.isEmpty) throw new Error('TRAILING_BYTES_IN_CA_EXTENSIONS')

	let sawBc = false
	let sawKu = false
	let minSerial: bigint | null = null
	let maxSerial: bigint | null = null
	const logPrefixUrls: string[] = []

	const er = new DerReader(extsSeq.value)
	while (!er.isEmpty) {
		const ext = parseX509ExtensionSeq(er.expectTag(0x30).value)
		if (bytesEqual(ext.oidBytes, OID_EXT_BASIC_CONSTRAINTS)) {
			sawBc = true
		} else if (bytesEqual(ext.oidBytes, OID_EXT_KEY_USAGE)) {
			sawKu = true
		} else if (bytesEqual(ext.oidBytes, OID_EXT_SKI)) {
			const skiR = new DerReader(ext.valueOctets)
			const skiBytes = skiR.expectTag(0x04).value
			if (!bytesEqual(skiBytes, caIdBytes)) throw new Error('MTC_CA_SKI_MISMATCH')
		} else if (bytesEqual(ext.oidBytes, OID_EXT_MTC_CA_SHA256)) {
			if (!ext.critical) throw new Error('MTC_CA_EXTENSION_MUST_BE_CRITICAL')
			const mr = new DerReader(ext.valueOctets)
			const mSeq = mr.expectTag(0x30)
			const ms = new DerReader(mSeq.value)
			ms.expectTag(0x30) // cosigner alg
			minSerial = parseDerPositiveU64(ms.expectTag(0x02).value)
			maxSerial = parseDerPositiveU64(ms.expectTag(0x02).value)
		} else if (bytesEqual(ext.oidBytes, OID_EXT_C2SP_MTC_LOG_PREFIX)) {
			const pr = new DerReader(ext.valueOctets)
			const seqBody = pr.expectTag(0x30)
			const sr = new DerReader(seqBody.value)
			while (!sr.isEmpty) {
				const s = utf8Decode(sr.expectTag(0x16).value).replace(/\/+$/, '')
				if (s) logPrefixUrls.push(s)
			}
		} else if (ext.critical) {
			throw new Error(`UNRECOGNIZED_CRITICAL_EXTENSION_IN_MTC_CA:${ext.oidDotted}`)
		}
	}

	if (!sawBc || !sawKu || minSerial === null || maxSerial === null) {
		throw new Error('INCOMPLETE_MTC_CA_EXTENSIONS')
	}

	return {
		caIdBytes,
		caIdDotted: trustAnchorBytesToDotted(caIdBytes),
		cosignerAlg,
		cosignerPublicKey,
		minSerial,
		maxSerial,
		notBeforeUnix,
		notAfterUnix,
		logPrefixUrls
	}
}

export interface DecodedMtcCosignature {
	cosignerIdBytes: Uint8Array
	cosignerIdDotted: string
	signatureBytes: Uint8Array
}

export interface DecodedMtcProof {
	extensionsWire: Uint8Array
	start: bigint
	end: bigint
	inclusionProof: Uint8Array
	signaturesWire: Uint8Array
	signatures: DecodedMtcCosignature[]
}

function decodeMtcExtensionsLength(raw: Uint8Array, offset: number): number {
	if (offset + 2 > raw.length) throw new Error('EOF_READING_MTC_EXTENSIONS_LEN')
	const extLen = readU16be(raw, offset)
	const end = offset + 2 + extLen
	if (end > raw.length) throw new Error('TRUNCATED_MTC_EXTENSIONS')
	let pos = offset + 2
	let prevType = -1
	while (pos < end) {
		if (pos + 4 > end) throw new Error('TRUNCATED_MTC_EXTENSION_ITEM')
		const extType = readU16be(raw, pos)
		const dataLen = readU16be(raw, pos + 2)
		if (extType <= prevType) throw new Error('MTC_EXTENSIONS_NOT_STRICTLY_ASCENDING')
		prevType = extType
		pos += 4 + dataLen
		if (pos > end) throw new Error('TRUNCATED_MTC_EXTENSION_DATA')
	}
	return end
}

export function decodeMtcProof(raw: Uint8Array): DecodedMtcProof {
	const extEnd = decodeMtcExtensionsLength(raw, 0)
	const extensionsWire = raw.subarray(0, extEnd)
	let pos = extEnd
	if (pos + 6 + 6 + 2 > raw.length) {
		throw new Error('EOF_READING_MTC_PROOF_HEADER')
	}
	const start = readU48be(raw, pos)
	pos += 6
	const end = readU48be(raw, pos)
	pos += 6
	const incLen = readU16be(raw, pos)
	pos += 2
	if (incLen % 32 !== 0 || pos + incLen + 3 > raw.length) {
		throw new Error('INVALID_OR_TRUNCATED_MTC_PROOF_INCLUSION_BYTES')
	}
	const inclusionProof = raw.subarray(pos, pos + incLen)
	pos += incLen

	const sigsLen = readU24be(raw, pos)
	pos += 3
	if (pos + sigsLen !== raw.length) {
		throw new Error('MTC_PROOF_TRAILING_OR_TRUNCATED_SIGNATURES')
	}
	const signaturesWire = raw.subarray(pos, raw.length)
	const signatures: DecodedMtcCosignature[] = []
	let prevId: Uint8Array | null = null
	while (pos < raw.length) {
		const idLen = raw[pos]
		pos += 1
		if (idLen === 0 || pos + idLen + 2 > raw.length) {
			throw new Error('INVALID_COSIGNATURE_ID_FIELD')
		}
		const idBytes = raw.subarray(pos, pos + idLen)
		pos += idLen
		if (prevId && compareCosignerIds(prevId, idBytes) >= 0) {
			throw new Error('MTC_PROOF_COSIGNER_IDS_NOT_STRICTLY_ASCENDING')
		}
		prevId = idBytes
		const sigLen = readU16be(raw, pos)
		pos += 2
		if (pos + sigLen > raw.length) {
			throw new Error('TRUNCATED_COSIGNATURE_BYTES')
		}
		const signatureBytes = raw.subarray(pos, pos + sigLen)
		pos += sigLen
		signatures.push({
			cosignerIdBytes: idBytes,
			cosignerIdDotted: trustAnchorBytesToDotted(idBytes),
			signatureBytes
		})
	}

	return {
		extensionsWire,
		start,
		end,
		inclusionProof,
		signaturesWire,
		signatures
	}
}

export function encodeCosignedSubtreeSigningBytes(params: {
	cosignerName: string
	timestamp: bigint
	logOrigin: string
	start: bigint
	end: bigint
	subtreeHash: Uint8Array
}): Uint8Array {
	if (!isValidSubtree(params.start, params.end)) {
		throw new Error(`COSIGNED_SUBTREE_NOT_ALIGNED:[${params.start},${params.end})`)
	}
	const cName = utf8Encode(params.cosignerName)
	const lOrig = utf8Encode(params.logOrigin)
	if (cName.length === 0 || cName.length > 255 || lOrig.length === 0 || lOrig.length > 255) {
		throw new Error('COSIGNED_SUBTREE_ORIGIN_NAME_LEN_OUT_OF_RANGE')
	}
	if (params.subtreeHash.length !== 32) {
		throw new Error('INVALID_SUBTREE_HASH_LEN')
	}
	return concatBytes(
		COSIGNED_SUBTREE_LABEL_V1,
		new Uint8Array([cName.length]),
		cName,
		u64be(params.timestamp),
		new Uint8Array([lOrig.length]),
		lOrig,
		u64be(params.start),
		u64be(params.end),
		params.subtreeHash
	)
}

// Rust serializes u64 serials as JSON integers. Keep their original decimal spelling
// across SSR, the overview API and the worker instead of rounding them to a JS number.
export function parseCosignersStatus(text: string): MtcCosignersStatus {
	return JSON.parse(text, (_key, value: unknown, context?: { source?: string }) => {
		if (typeof value !== 'number' || Number.isSafeInteger(value)) return value
		if (!context?.source || !/^\d+$/.test(context.source)) {
			throw new Error('MTC_STATUS_REQUIRES_LOSSLESS_INTEGER_PARSING')
		}
		return context.source
	})
}

export function encodeRevocationStatusSigningPayload(status: MtcCosignersStatus): Uint8Array {
	const caIdBytes = hexToBytes(status.caIdRelOidHex)
	const parts: Uint8Array[] = [
		MTC_REVOCATION_STATUS_SIG_LABEL,
		new Uint8Array([caIdBytes.length]),
		caIdBytes,
		u64be(BigInt(status.statusIssuedAtUnix)),
		u64be(BigInt(status.statusExpiresAtUnix)),
		u16be(status.currentLogNumber),
		u32be(status.revokedSerials.length)
	]
	for (const s of status.revokedSerials) {
		parts.push(u64be(BigInt(s)))
	}
	parts.push(u32be(status.retiredSerialRanges.length))
	for (const r of status.retiredSerialRanges) {
		parts.push(u64be(BigInt(r.startInclusive)))
		parts.push(u64be(BigInt(r.endInclusive)))
	}
	parts.push(u32be(status.activeLandmarkSubtrees.length))
	for (const lm of status.activeLandmarkSubtrees) {
		parts.push(u16be(lm.logNumber))
		parts.push(u64be(BigInt(lm.landmarkNumber)))
		parts.push(u64be(BigInt(lm.start)))
		parts.push(u64be(BigInt(lm.end)))
		parts.push(hexToBytes(lm.subtreeHashHex))
		parts.push(u64be(BigInt(lm.expiryUnix)))
	}
	return concatBytes(...parts)
}

export async function computeC2spCosignerKeyId(
	cosignerName: string,
	rawPublicKey: Uint8Array,
	alg: 'ML-DSA-44' | 'ML-DSA-65' = 'ML-DSA-44'
): Promise<Uint8Array> {
	const typeByte = alg === 'ML-DSA-44' ? C2SP_NOTE_TYPE_ML_DSA_44 : C2SP_NOTE_TYPE_ML_DSA_65
	const digest = await sha256(
		concatBytes(utf8Encode(cosignerName), new Uint8Array([0x0a, typeByte]), rawPublicKey)
	)
	return digest.subarray(0, 4)
}

/**
 * Parses a `c2sp.org/signed-note` MTC checkpoint text document.
 */
export function parseC2spCheckpoint(text: string): ParsedC2spCheckpoint {
	const splitIdx = text.indexOf('\n\n')
	if (splitIdx < 0) throw new Error('MALFORMED_C2SP_SIGNED_NOTE')
	const bodyLines = text.slice(0, splitIdx).split('\n')
	if (bodyLines.length !== 3 || !/^(0|[1-9]\d{0,14})$/.test(bodyLines[1])) {
		throw new Error('INVALID_C2SP_CHECKPOINT_BODY')
	}
	const origin = bodyLines[0]
	const treeSize = BigInt(bodyLines[1])
	if (treeSize >= 1n << 48n) throw new Error('CHECKPOINT_TREE_SIZE_EXCEEDS_UINT48')
	const rootHashBytes = base64ToBytes(bodyLines[2].trim())
	if (rootHashBytes.length !== 32) throw new Error('INVALID_CHECKPOINT_ROOT_HASH_LEN')

	const sigLines = text
		.slice(splitIdx + 2)
		.split('\n')
		.filter((l) => l.trim().length > 0)
	const signatures: ParsedC2spSignature[] = []
	for (const line of sigLines) {
		if (!line.startsWith('— ')) throw new Error('INVALID_SIGNED_NOTE_SIGNATURE_PREFIX')
		const rest = line.slice(2).trim()
		const sp = rest.indexOf(' ')
		if (sp <= 0) throw new Error('MALFORMED_SIGNED_NOTE_SIGNATURE_LINE')
		const signerName = rest.slice(0, sp)
		const rawSigPayload = base64ToBytes(rest.slice(sp + 1).trim())
		if (rawSigPayload.length < 12) throw new Error('TRUNCATED_SIGNED_NOTE_SIGNATURE_PAYLOAD')
		const keyIdHex = bytesToHex(rawSigPayload.subarray(0, 4))
		const timestampUnix = Number(readU64be(rawSigPayload, 4))
		const signatureBytes = rawSigPayload.subarray(12)
		signatures.push({
			signerName,
			keyIdHex,
			timestampUnix,
			signatureBytes,
			rawLine: line
		})
	}
	return {
		origin,
		treeSize,
		rootHashHex: bytesToHex(rootHashBytes),
		rootHashBytes,
		signatures
	}
}

/**
 * Parses a `c2sp.org/mtc-tlog` `/landmarks` text document (`<latest>\n<size> <expiry>\n...0 0\n`).
 */
export function parseC2spLandmarks(text: string): ParsedC2spLandmarks {
	const lines = text
		.replace(/\r\n/g, '\n')
		.split('\n')
		.map((l) => l.trim())
		.filter(Boolean)
	if (lines.length === 0) return { latestLandmarkNumber: 0, entries: [] }
	const latestLandmarkNumber = Number.parseInt(lines[0], 10) || 0
	const entries: ParsedC2spLandmarks['entries'] = []
	// Lines after the first list active landmarks newest-first down to `0 0`.
	const pairs: Array<{ treeSize: number; expiryUnix: number }> = []
	for (let i = 1; i < lines.length; i += 1) {
		const [szStr, expStr] = lines[i].split(/\s+/)
		const treeSize = Number.parseInt(szStr ?? '0', 10)
		const expiryUnix = Number.parseInt(expStr ?? '0', 10)
		if (treeSize === 0 && expiryUnix === 0) break
		if (!Number.isNaN(treeSize) && !Number.isNaN(expiryUnix)) {
			pairs.push({ treeSize, expiryUnix })
		}
	}
	// Map descending lines back to landmark numbers.
	for (let i = 0; i < pairs.length; i += 1) {
		const lmNo = Math.max(1, latestLandmarkNumber - i)
		entries.push({
			landmarkNumber: lmNo,
			treeSize: pairs[i].treeSize,
			expiryUnix: pairs[i].expiryUnix
		})
	}
	return { latestLandmarkNumber, entries }
}

/**
 * Formats a 0-based tile index per `C2SP tlog-tiles@v1.0.0`:
 * `0 -> "000"`, `67 -> "067"`, `1234067 -> "x001/x234/067"`.
 */
export function formatC2spTileIndexPath(tileIndex: number): string {
	let n = Math.max(0, Math.floor(tileIndex))
	const groups: string[] = [String(n % 1000).padStart(3, '0')]
	n = Math.floor(n / 1000)
	while (n > 0) {
		groups.push(`x${String(n % 1000).padStart(3, '0')}`)
		n = Math.floor(n / 1000)
	}
	groups.reverse()
	return groups.join('/')
}

export function formatC2spEntryBundlePath(leafIndex: number, treeSize: number): string {
	const tileIndex = Math.floor(leafIndex / MTC_TILE_WIDTH)
	const tileStart = tileIndex * MTC_TILE_WIDTH
	const remaining = Math.max(0, treeSize - tileStart)
	const idxPath = formatC2spTileIndexPath(tileIndex)
	if (remaining >= MTC_TILE_WIDTH) {
		return `tile/entries/${idxPath}`
	}
	return `tile/entries/${idxPath}.p/${Math.max(1, remaining)}`
}

export function formatC2spHashTilePath(level: number, leafIndex: number, treeSize: number): string {
	const stride = MTC_TILE_WIDTH ** (level + 1)
	const subWidth = MTC_TILE_WIDTH ** level
	const tileIndex = Math.floor(leafIndex / stride)
	const tileStart = tileIndex * stride
	const remainingNodes = Math.floor(Math.max(0, treeSize - tileStart) / subWidth)
	const idxPath = formatC2spTileIndexPath(tileIndex)
	if (remainingNodes >= MTC_TILE_WIDTH) {
		return `tile/${level}/${idxPath}`
	}
	return `tile/${level}/${idxPath}.p/${Math.max(1, remainingNodes)}`
}

/**
 * Decodes a `C2SP tlog-tiles` `/tile/entries/...` bundle (`u16be len || MTCLogEntry` repeated).
 */
export function decodeEntryBundle(
	bundleBytes: Uint8Array,
	logNumber: number,
	firstLeafIndex: number
): DecodedMtcLogEntry[] {
	const out: DecodedMtcLogEntry[] = []
	let pos = 0
	let idx = firstLeafIndex
	while (pos < bundleBytes.length) {
		if (pos + 2 > bundleBytes.length) throw new Error('TRUNCATED_ENTRY_BUNDLE_LEN')
		const len = readU16be(bundleBytes, pos)
		pos += 2
		if (pos + len > bundleBytes.length) throw new Error('TRUNCATED_ENTRY_BUNDLE_BODY')
		const entryBytes = bundleBytes.subarray(pos, pos + len)
		pos += len
		out.push(decodeSingleMtcLogEntry(entryBytes, logNumber, idx))
		idx += 1
	}
	return out
}

export function decodeSingleMtcLogEntry(
	entryBytes: Uint8Array,
	logNumber: number,
	leafIndex: number
): DecodedMtcLogEntry {
	const serialHex = u64ToSerialHex(encodeMtcSerial(logNumber, BigInt(leafIndex)))
	const extEnd = decodeMtcExtensionsLength(entryBytes, 0)
	if (extEnd + 2 > entryBytes.length) throw new Error('TRUNCATED_MTC_LOG_ENTRY_TYPE')
	const entryType = readU16be(entryBytes, extEnd)
	const rest = entryBytes.subarray(extEnd + 2)
	const emptySans: DecodedSanList = { dns: [], ips: [], uris: [], emails: [] }

	if (entryType === 0x0000) {
		return {
			index: leafIndex,
			serialHex,
			entryType,
			isNull: true,
			issuerCaIdDotted: null,
			notBeforeUnix: null,
			notAfterUnix: null,
			commonName: null,
			sans: emptySans,
			ekuOids: [],
			spkiAlgOid: null,
			spkiAlgName: null,
			spkiSha256Hex: null,
			rawByteLength: entryBytes.length
		}
	}

	const r = new DerReader(rest)
	r.expectTag(0xa0) // version
	const issuerCaIdDotted = trustAnchorBytesToDotted(parseTrustAnchorDn(r.expectTag(0x30).value))
	const { notBeforeUnix, notAfterUnix } = parseValiditySeq(r.expectTag(0x30).value)
	const commonName = parseCommonNameFromDn(r.expectTag(0x30).value)
	const spkiAlgSeq = r.expectTag(0x30)
	const algR = new DerReader(spkiAlgSeq.value)
	const spkiAlgOid = oidBytesToDotted(algR.expectTag(0x06).value)
	const spkiSha256Hex = bytesToHex(r.expectTag(0x04).value)

	let sans: DecodedSanList = emptySans
	let ekuOids: string[] = []
	while (!r.isEmpty) {
		const opt = r.nextTlv()
		if (opt.tag === 0xa3) {
			const erOuter = new DerReader(opt.value)
			const extsSeq = erOuter.expectTag(0x30)
			const er = new DerReader(extsSeq.value)
			while (!er.isEmpty) {
				const ext = parseX509ExtensionSeq(er.expectTag(0x30).value)
				if (bytesEqual(ext.oidBytes, OID_EXT_SAN)) {
					sans = parseSanExtension(ext.valueOctets)
				} else if (bytesEqual(ext.oidBytes, OID_EXT_EKU)) {
					ekuOids = parseEkuExtension(ext.valueOctets)
				}
			}
		}
	}

	return {
		index: leafIndex,
		serialHex,
		entryType,
		isNull: false,
		issuerCaIdDotted,
		notBeforeUnix,
		notAfterUnix,
		commonName,
		sans,
		ekuOids,
		spkiAlgOid,
		spkiAlgName: spkiAlgOidToName(spkiAlgOid),
		spkiSha256Hex,
		rawByteLength: entryBytes.length
	}
}
