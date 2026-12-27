import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import {
	bytesEqual,
	bytesToHex,
	concatBytes,
	hexToBytes,
	parsePemBlock,
	u64ToSerialHex
} from './bytes'
import {
	DER_ALG_ID_MTC_PROOF,
	DerReader,
	OID_EXT_BASIC_CONSTRAINTS,
	OID_EXT_EKU,
	OID_EXT_KEY_USAGE,
	OID_EXT_SAN,
	OID_KP_CLIENT_AUTH,
	OID_KP_SERVER_AUTH,
	extractSpkiAlgAndKeyBytes,
	oidBytesToDotted,
	parseDerPositiveU64,
	parseEkuExtension,
	parseSanExtension,
	parseTrustAnchorDn,
	parseValiditySeq,
	parseX509ExtensionSeq,
	validateDerBitString
} from './der'
import { evaluateSubtreeInclusionProof, sha256, verifySubtreeConsistencyProof } from './merkle'
import {
	MTC_MIN_SERIAL,
	TRACK_A_MAX_LIFETIME_SECS,
	TRACK_B_MAX_LIFETIME_SECS,
	computeC2spCosignerKeyId,
	decodeMtcProof,
	decodeMtcSerial,
	encodeCosignedSubtreeSigningBytes,
	encodeRevocationStatusSigningPayload,
	inferTrackFromLogNumber,
	issuanceLogIdBytes,
	parseC2spCheckpoint,
	parseUnsignedMtcCaCertificateDer,
	trackAllowsLogNumber,
	trustAnchorBytesToDotted,
	trustAnchorBytesToOrigin
} from './plants'
import type {
	DecodedSanList,
	MtcCosignersStatus,
	MtcLandmarkSubtree,
	MtcTamperOptions,
	MtcTrackSlug,
	MtcVerificationReport,
	MtcVerifyStepResult,
	ParsedC2spCheckpoint,
	VerifiedC2spSignature
} from './types'

const OID_SERVER_AUTH_DOTTED = oidBytesToDotted(OID_KP_SERVER_AUTH)
const OID_CLIENT_AUTH_DOTTED = oidBytesToDotted(OID_KP_CLIENT_AUTH)

function verifyMlDsa(alg: string, sig: Uint8Array, msg: Uint8Array, pk: Uint8Array): boolean {
	try {
		if (alg === 'ML-DSA-65') {
			return ml_dsa65.verify(sig, msg, pk)
		}
		return ml_dsa44.verify(sig, msg, pk)
	} catch {
		return false
	}
}

/**
 * Mutates one printable byte inside the first DNS/URI SAN value in `certDer` for the
 * interactive tamper demonstration without corrupting ASN.1 DER framing.
 */
function tamperFirstSanByteInDer(certDer: Uint8Array): Uint8Array {
	const copy = new Uint8Array(certDer)
	try {
		const top = new DerReader(copy)
		const certSeq = top.expectTag(0x30)
		const cr = new DerReader(certSeq.value)
		const tbs = cr.expectTag(0x30)
		const tr = new DerReader(tbs.value)
		tr.expectTag(0xa0)
		tr.expectTag(0x02)
		tr.expectTag(0x30)
		tr.expectTag(0x30)
		tr.expectTag(0x30)
		tr.expectTag(0x30)
		tr.expectTag(0x30)
		while (!tr.isEmpty) {
			const opt = tr.nextTlv()
			if (opt.tag === 0xa3) {
				const erOuter = new DerReader(opt.value)
				const extsSeq = erOuter.expectTag(0x30)
				const er = new DerReader(extsSeq.value)
				while (!er.isEmpty) {
					const extTlv = er.expectTag(0x30)
					const ext = parseX509ExtensionSeq(extTlv.value)
					if (bytesEqual(ext.oidBytes, OID_EXT_SAN)) {
						const sanOuter = new DerReader(ext.valueOctets)
						const sanSeq = sanOuter.expectTag(0x30)
						const sr = new DerReader(sanSeq.value)
						if (!sr.isEmpty) {
							const gn = sr.nextTlv()
							if (gn.value.length > 0) {
								const byteOffset = gn.value.byteOffset - copy.byteOffset
								// Flip lowest bit of a printable ASCII char so it stays valid ASCII.
								copy[byteOffset] ^= 0x01
								return copy
							}
						}
					}
				}
			}
		}
	} catch {
		// Fall through to flipping a byte inside the TBS if structure differs.
	}
	if (copy.length > 24) copy[24] ^= 0x01
	return copy
}

export interface VerifyMtcInput {
	certPemOrDer: string | Uint8Array
	caPem: string
	cosigners: MtcCosignersStatus
	tamper?: MtcTamperOptions
}

export type LandmarkEvidenceLoader = (landmark: MtcLandmarkSubtree) => Promise<{
	checkpointText: string
	consistencyProof: Uint8Array
}>

/**
 * Full 12-step clock-anchored IETF PLANTS (`draft-ietf-plants-merkle-tree-certs-09` §7.2)
 * MTC verifier mirroring `crates/rta-core/src/mtc_plants/verify.rs`.
 */
export async function verifyMtcCertificate12Step(
	input: VerifyMtcInput,
	loadEvidence?: LandmarkEvidenceLoader
): Promise<MtcVerificationReport> {
	const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now()
	const steps: MtcVerifyStepResult[] = []
	const emptySans: DecodedSanList = { dns: [], ips: [], uris: [], emails: [] }

	let certDerBytes = 0
	let proofBytes = 0
	let inclusionHashCount = 0
	let signatureCount = 0
	let asymmetricSignaturesVerified = 0
	let serialHex: string | null = null
	let logNumber: number | null = null
	let entryIndex: number | null = null
	let issuerCaIdDotted: string | null = null
	let subjectSpkiAlg: string | null = null
	let notBeforeUnix: number | null = null
	let notAfterUnix: number | null = null
	let sans: DecodedSanList = emptySans
	let ekuOids: string[] = []
	let subtreeStart: number | null = null
	let subtreeEnd: number | null = null
	let entryHashHex: string | null = null
	let subtreeHashHex: string | null = null
	let inclusionSteps: Array<{ level: number; side: 'left' | 'right'; siblingHex: string }> = []
	let landmarkNumber: number | null = null
	let verifiedMirrorOrgs: string[] = []
	let caCosignerVerified = false
	let revocationStatusVerified = false
	let detectedTrack: MtcTrackSlug | null = input.cosigners.track

	const finish = (
		valid: boolean,
		mode: MtcVerificationReport['mode'],
		errorCode: string | null = null,
		errorMessage: string | null = null
	): MtcVerificationReport => {
		const t1 = typeof performance !== 'undefined' ? performance.now() : Date.now()
		return {
			valid,
			mode,
			track: detectedTrack,
			durationMs: Math.max(0.01, Number((t1 - t0).toFixed(2))),
			certDerBytes,
			proofBytes,
			inclusionHashCount,
			signatureCount,
			asymmetricSignaturesVerified,
			serialHex,
			logNumber,
			entryIndex,
			issuerCaIdDotted,
			subjectSpkiAlg,
			notBeforeUnix,
			notAfterUnix,
			sans,
			ekuOids,
			subtreeStart,
			subtreeEnd,
			entryHashHex,
			subtreeHashHex,
			inclusionSteps,
			landmarkNumber,
			verifiedMirrorOrgs,
			caCosignerVerified,
			revocationStatusVerified,
			errorCode,
			errorMessage,
			steps
		}
	}

	// Parse pinned RFC 9925 unsigned MTC CA certificate first.
	let caParsed: ReturnType<typeof parseUnsignedMtcCaCertificateDer>
	try {
		const caBlock = parsePemBlock(input.caPem)
		caParsed = parseUnsignedMtcCaCertificateDer(caBlock.der)
	} catch (err) {
		steps.push({
			step: 1,
			id: 'trust-anchor',
			status: 'fail',
			summary: 'Failed to parse pinned RFC 9925 MTC CA trust anchor',
			detail: err instanceof Error ? err.message : String(err)
		})
		return finish(false, 'failed', 'INVALID_CA_ANCHOR', String(err))
	}

	// Decode certificate PEM / DER and apply optional SAN tamper simulation.
	let certDer: Uint8Array
	try {
		certDer =
			typeof input.certPemOrDer === 'string'
				? parsePemBlock(input.certPemOrDer).der
				: new Uint8Array(input.certPemOrDer)
		if (input.tamper?.flipSanBit) {
			certDer = tamperFirstSanByteInDer(certDer)
		}
		certDerBytes = certDer.length
	} catch (err) {
		steps.push({
			step: 1,
			id: 'alg-oid',
			status: 'fail',
			summary: 'Certificate PEM/DER could not be decoded',
			detail: err instanceof Error ? err.message : String(err)
		})
		return finish(false, 'failed', 'MALFORMED_PEM', String(err))
	}

	// Step 1: Outer/Inner AlgorithmIdentifier == id-alg-mtcProof (1.3.6.1.5.5.7.6.67, params absent)
	let tbsBody: Uint8Array
	let sigBitStringBody: Uint8Array
	let versionTlv: Uint8Array
	let serialVal: Uint8Array
	let issuerTlv: Uint8Array
	let issuerBody: Uint8Array
	let validityTlv: Uint8Array
	let validityBody: Uint8Array
	let subjectTlv: Uint8Array
	let spkiTlv: Uint8Array
	let tailAfterSpki: Uint8Array
	let extsSeqBody: Uint8Array | null = null

	try {
		const top = new DerReader(certDer)
		const certSeq = top.expectTag(0x30)
		if (!top.isEmpty) throw new Error('TRAILING_BYTES_IN_CERTIFICATE')
		const cr = new DerReader(certSeq.value)
		const tbs = cr.expectTag(0x30)
		const outerAlg = cr.expectTag(0x30)
		const sigBs = cr.expectTag(0x03)
		if (!cr.isEmpty) throw new Error('EXTRA_FIELDS_IN_CERTIFICATE')
		if (!bytesEqual(outerAlg.full, DER_ALG_ID_MTC_PROOF)) {
			throw new Error('OUTER_ALG_NOT_ID_ALG_MTC_PROOF')
		}
		tbsBody = tbs.value
		sigBitStringBody = sigBs.value

		const tr = new DerReader(tbsBody)
		const ver = tr.expectTag(0xa0)
		if (!bytesEqual(ver.value, new Uint8Array([0x02, 0x01, 0x02]))) {
			throw new Error('CERT_NOT_X509_V3')
		}
		versionTlv = ver.full
		serialVal = tr.expectTag(0x02).value
		const innerAlg = tr.expectTag(0x30)
		if (!bytesEqual(innerAlg.full, DER_ALG_ID_MTC_PROOF)) {
			throw new Error('INNER_ALG_NOT_ID_ALG_MTC_PROOF')
		}
		const iss = tr.expectTag(0x30)
		issuerTlv = iss.full
		issuerBody = iss.value
		const val = tr.expectTag(0x30)
		validityTlv = val.full
		validityBody = val.value
		const subj = tr.expectTag(0x30)
		subjectTlv = subj.full
		const spki = tr.expectTag(0x30)
		spkiTlv = spki.full
		const consumedUpToSpki = spki.full.byteOffset + spki.full.byteLength - tbsBody.byteOffset
		tailAfterSpki = tbsBody.subarray(consumedUpToSpki)

		while (!tr.isEmpty) {
			const opt = tr.nextTlv()
			if (opt.tag === 0xa3) {
				const erOuter = new DerReader(opt.value)
				const es = erOuter.expectTag(0x30)
				if (!erOuter.isEmpty) throw new Error('TRAILING_BYTES_IN_EXTENSIONS_WRAPPER')
				extsSeqBody = es.value
			}
		}

		steps.push({
			step: 1,
			id: 'alg-oid',
			status: 'pass',
			summary: 'Outer & inner signatureAlgorithm match id-alg-mtcProof (1.3.6.1.5.5.7.6.67)',
			detail: 'Parameters strictly absent; X.509v3 minimal DER framing verified.'
		})
	} catch (err) {
		const msg = err instanceof Error ? err.message : String(err)
		steps.push({
			step: 1,
			id: 'alg-oid',
			status: 'fail',
			summary: 'X.509v3 / id-alg-mtcProof framing check failed',
			detail: msg
		})
		return finish(false, 'failed', 'MALFORMED_DER', msg)
	}

	// Step 2: signatureValue BIT STRING (0 unused bits) & strict MTCProof parse
	let proof: ReturnType<typeof decodeMtcProof>
	try {
		if (sigBitStringBody.length === 0 || sigBitStringBody[0] !== 0x00) {
			throw new Error('NON_ZERO_UNUSED_BITS_IN_MTC_PROOF')
		}
		const rawProof = validateDerBitString(sigBitStringBody)
		proofBytes = rawProof.length
		proof = decodeMtcProof(rawProof)
		subtreeStart = Number(proof.start)
		subtreeEnd = Number(proof.end)
		inclusionHashCount = proof.inclusionProof.length / 32
		signatureCount = proof.signatures.length
		steps.push({
			step: 2,
			id: 'mtc-proof',
			status: 'pass',
			summary: `Decoded MTCProof (${proofBytes} B): subtree [${subtreeStart}, ${subtreeEnd}), ${inclusionHashCount} hashes, ${signatureCount} cosig(s)`,
			detail:
				signatureCount === 0
					? '0 embedded cosignatures (Landmark-Relative mode candidate).'
					: `${signatureCount} strictly-ascending cosigner signatures embedded (Standalone mode).`
		})
	} catch (err) {
		const msg = err instanceof Error ? err.message : String(err)
		steps.push({
			step: 2,
			id: 'mtc-proof',
			status: 'fail',
			summary: 'MTCProof binary decoding failed',
			detail: msg
		})
		return finish(false, 'failed', 'MALFORMED_MTC_PROOF', msg)
	}

	// Step 3: Positive 64-bit serialNumber & Issuer TrustAnchorId match against pinned CA
	let serial: bigint
	try {
		serial = parseDerPositiveU64(serialVal)
		serialHex = u64ToSerialHex(serial)
		const certIssuerId = parseTrustAnchorDn(issuerBody)
		issuerCaIdDotted = trustAnchorBytesToDotted(certIssuerId)
		if (!bytesEqual(certIssuerId, caParsed.caIdBytes)) {
			throw new Error(
				`ISSUER_MISMATCH: cert issuer ${issuerCaIdDotted} != pinned CA ${caParsed.caIdDotted}`
			)
		}
		steps.push({
			step: 3,
			id: 'issuer-serial',
			status: 'pass',
			summary: `Issuer TrustAnchorId ${issuerCaIdDotted} matches pinned CA; serial 0x${serialHex}`,
			detail: `CA rolling serial bounds: 0x${u64ToSerialHex(caParsed.minSerial)} .. 0x${u64ToSerialHex(caParsed.maxSerial)}`
		})
	} catch (err) {
		const msg = err instanceof Error ? err.message : String(err)
		steps.push({
			step: 3,
			id: 'issuer-serial',
			status: 'fail',
			summary: 'Issuer TrustAnchorId or serial check failed',
			detail: msg
		})
		return finish(false, 'failed', 'ISSUER_MISMATCH', msg)
	}

	// Step 4: Wall-clock validity & track maximum lifetime enforcement
	let nowUnix = input.tamper?.customNowUnix ?? Math.floor(Date.now() / 1000)
	try {
		const val = parseValiditySeq(validityBody)
		notBeforeUnix = val.notBeforeUnix
		notAfterUnix = val.notAfterUnix
		if (input.tamper?.expiredClock) nowUnix = notAfterUnix + 86_400
		const maxLifetime =
			input.cosigners.track === 'track-a' ? TRACK_A_MAX_LIFETIME_SECS : TRACK_B_MAX_LIFETIME_SECS
		const lifetimeSecs = notAfterUnix - notBeforeUnix + 1
		if (nowUnix < notBeforeUnix) {
			throw new Error(`CERT_NOT_YET_VALID (now=${nowUnix} < notBefore=${notBeforeUnix})`)
		}
		if (nowUnix > notAfterUnix) {
			throw new Error(`CERT_EXPIRED (now=${nowUnix} > notAfter=${notAfterUnix})`)
		}
		if (lifetimeSecs > maxLifetime) {
			throw new Error(`LIFETIME_EXCEEDS_TRACK_POLICY (${lifetimeSecs}s > ${maxLifetime}s)`)
		}
		const days = (lifetimeSecs / 86_400).toFixed(1).replace(/\.0$/, '')
		steps.push({
			step: 4,
			id: 'validity',
			status: 'pass',
			summary: `Wall-clock valid (${days}d lifetime within ${maxLifetime / 86_400}d track cap)`,
			detail: `${new Date(notBeforeUnix * 1000).toISOString()} → ${new Date(notAfterUnix * 1000).toISOString()}`
		})
	} catch (err) {
		const msg = err instanceof Error ? err.message : String(err)
		steps.push({
			step: 4,
			id: 'validity',
			status: 'fail',
			summary: 'Wall-clock validity window check failed',
			detail: msg
		})
		return finish(false, 'failed', 'VALIDITY_FAILED', msg)
	}

	// Step 5: Leaf SPKI & X.509v3 extension policy (Track A serverAuth isolation vs Track B)
	let spkiAlgTlv: Uint8Array
	try {
		const spki = extractSpkiAlgAndKeyBytes(spkiTlv)
		spkiAlgTlv = spki.algTlv
		subjectSpkiAlg = `${spki.algName} (${spki.algOidDotted})`
		if (!extsSeqBody) throw new Error('MISSING_X509_V3_EXTENSIONS')
		const er = new DerReader(extsSeqBody)
		const seenOids = new Set<string>()
		let sawBasicConstraints = false
		while (!er.isEmpty) {
			const ext = parseX509ExtensionSeq(er.expectTag(0x30).value)
			if (seenOids.has(ext.oidDotted)) {
				throw new Error(`DUPLICATE_EXTENSION:${ext.oidDotted}`)
			}
			seenOids.add(ext.oidDotted)
			if (bytesEqual(ext.oidBytes, OID_EXT_BASIC_CONSTRAINTS)) {
				sawBasicConstraints = true
				// Leaf BasicConstraints MUST be empty SEQUENCE {} (cA=FALSE)
				if (!bytesEqual(ext.valueOctets, new Uint8Array([0x30, 0x00]))) {
					throw new Error('LEAF_BASIC_CONSTRAINTS_MUST_BE_NON_CA')
				}
			} else if (bytesEqual(ext.oidBytes, OID_EXT_KEY_USAGE)) {
				const usage = new DerReader(ext.valueOctets)
				const bits = validateDerBitString(usage.expectTag(0x03).value)
				if (!usage.isEmpty || (bits[0] & 0x04) !== 0) throw new Error('INVALID_LEAF_KEY_USAGE')
			} else if (bytesEqual(ext.oidBytes, OID_EXT_SAN)) {
				if (subjectTlv.length === 2 && !ext.critical) throw new Error('SAN_MUST_BE_CRITICAL')
				sans = parseSanExtension(ext.valueOctets)
			} else if (bytesEqual(ext.oidBytes, OID_EXT_EKU)) {
				ekuOids = parseEkuExtension(ext.valueOctets)
			} else if (ext.critical) {
				throw new Error(`UNRECOGNIZED_CRITICAL_EXTENSION:${ext.oidDotted}`)
			}
		}
		if (!sawBasicConstraints) throw new Error('MISSING_BASIC_CONSTRAINTS')
		if (input.cosigners.track === 'track-a') {
			if (ekuOids.length !== 1 || ekuOids[0] !== OID_SERVER_AUTH_DOTTED) {
				throw new Error('TRACK_A_REQUIRES_PURE_SERVER_AUTH_EKU')
			}
			if (sans.uris.length > 0 || sans.emails.length > 0) {
				throw new Error('TRACK_A_FORBIDS_URI_OR_EMAIL_SAN')
			}
			if (sans.dns.length === 0 && sans.ips.length === 0) {
				throw new Error('TRACK_A_REQUIRES_DNS_OR_IP_SAN')
			}
		} else {
			if (
				sans.dns.length === 0 &&
				sans.ips.length === 0 &&
				sans.uris.length === 0 &&
				sans.emails.length === 0
			) {
				throw new Error('TRACK_B_REQUIRES_AT_LEAST_ONE_SAN')
			}
		}
		const ekuNames = ekuOids.map((o) =>
			o === OID_SERVER_AUTH_DOTTED ? 'serverAuth' : o === OID_CLIENT_AUTH_DOTTED ? 'clientAuth' : o
		)
		steps.push({
			step: 5,
			id: 'extensions-spki',
			status: 'pass',
			summary: `SPKI ${spki.algName} (${spki.keyBytes.length} B); EKU [${ekuNames.join(', ')}]`,
			detail: `SANs: ${[...sans.dns, ...sans.uris, ...sans.ips].join(', ')}`
		})
	} catch (err) {
		const msg = err instanceof Error ? err.message : String(err)
		steps.push({
			step: 5,
			id: 'extensions-spki',
			status: 'fail',
			summary: 'SPKI or track extension policy violation',
			detail: msg
		})
		return finish(false, 'failed', 'POLICY_VIOLATION', msg)
	}

	// Step 6: Verify CA-signed revocation status feed signature & freshness
	try {
		if (
			!bytesEqual(hexToBytes(input.cosigners.caIdRelOidHex), caParsed.caIdBytes) ||
			!bytesEqual(hexToBytes(input.cosigners.caCosignerPublicKeyHex), caParsed.cosignerPublicKey)
		)
			throw new Error('CA_STATUS_ANCHOR_MISMATCH')
		const statusPayload = encodeRevocationStatusSigningPayload(input.cosigners)
		const statusSig = hexToBytes(input.cosigners.statusSignatureHex)
		const statusSigOk = verifyMlDsa(
			caParsed.cosignerAlg,
			statusSig,
			statusPayload,
			caParsed.cosignerPublicKey
		)
		asymmetricSignaturesVerified += 1
		if (!statusSigOk) {
			throw new Error('CA_REVOCATION_STATUS_SIGNATURE_INVALID')
		}
		const maxSkew = 300
		if (nowUnix + maxSkew < input.cosigners.statusIssuedAtUnix) {
			throw new Error('REVOCATION_STATUS_NOT_YET_VALID')
		}
		if (nowUnix > input.cosigners.statusExpiresAtUnix) {
			throw new Error('REVOCATION_STATUS_EXPIRED')
		}
		revocationStatusVerified = true
		steps.push({
			step: 6,
			id: 'revocation-feed',
			status: 'pass',
			summary: `CA-signed cosigners.json (${caParsed.cosignerAlg}) verified & fresh`,
			detail: `Valid until ${new Date(input.cosigners.statusExpiresAtUnix * 1000).toISOString()}`
		})
	} catch (err) {
		const msg = err instanceof Error ? err.message : String(err)
		steps.push({
			step: 6,
			id: 'revocation-feed',
			status: 'fail',
			summary: 'CA-signed revocation & landmark feed verification failed',
			detail: msg
		})
		return finish(false, 'failed', 'REVOCATION_FEED_INVALID', msg)
	}

	// Step 7: CA rolling serial bounds & O(log R) revoked/retired serial check
	try {
		if (serial < MTC_MIN_SERIAL || serial < caParsed.minSerial || serial > caParsed.maxSerial) {
			throw new Error(`SERIAL_OUT_OF_CA_BOUNDS: 0x${serialHex}`)
		}
		const revokedSet = input.cosigners.revokedSerials.map((s) => BigInt(s))
		if (input.tamper?.simulateRevoked) {
			revokedSet.push(serial)
		}
		revokedSet.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
		// Binary search over revoked serials
		let lo = 0
		let hi = revokedSet.length - 1
		let isRevoked = false
		while (lo <= hi) {
			const mid = (lo + hi) >>> 1
			if (revokedSet[mid] === serial) {
				isRevoked = true
				break
			}
			if (revokedSet[mid] < serial) lo = mid + 1
			else hi = mid - 1
		}
		if (isRevoked) {
			throw new Error(`SERIAL_REVOKED: 0x${serialHex}`)
		}
		for (const range of input.cosigners.retiredSerialRanges) {
			const rStart = BigInt(range.startInclusive)
			const rEnd = BigInt(range.endInclusive)
			if (serial >= rStart && serial <= rEnd) {
				throw new Error(`SERIAL_IN_RETIRED_GENERATION_RANGE: 0x${serialHex}`)
			}
		}
		steps.push({
			step: 7,
			id: 'revocation-lookup',
			status: 'pass',
			summary: `Serial 0x${serialHex} active (not in ${input.cosigners.revokedSerials.length} revoked / ${input.cosigners.retiredSerialRanges.length} retired ranges)`
		})
	} catch (err) {
		const msg = err instanceof Error ? err.message : String(err)
		steps.push({
			step: 7,
			id: 'revocation-lookup',
			status: 'fail',
			summary: 'Certificate serial is revoked, retired, or out of CA bounds',
			detail: msg
		})
		return finish(false, 'failed', 'SERIAL_REVOKED', msg)
	}

	// Step 8: Decompose 64-bit serial = (log_number << 48) | index & check track partition
	let entryIdxBig: bigint
	try {
		const decoded = decodeMtcSerial(serial)
		logNumber = decoded.logNumber
		entryIdxBig = decoded.index
		entryIndex = Number(decoded.index)
		detectedTrack = inferTrackFromLogNumber(logNumber)
		if (!trackAllowsLogNumber(input.cosigners.track, logNumber)) {
			throw new Error(`LOG_NUMBER_${logNumber}_DISALLOWED_ON_${input.cosigners.track}`)
		}
		steps.push({
			step: 8,
			id: 'serial-split',
			status: 'pass',
			summary: `Log generation #${logNumber}, leaf index #${entryIndex} (${input.cosigners.track})`,
			detail: `serial = (${logNumber} << 48) | ${entryIndex}`
		})
	} catch (err) {
		const msg = err instanceof Error ? err.message : String(err)
		steps.push({
			step: 8,
			id: 'serial-split',
			status: 'fail',
			summary: 'Serial partition check failed',
			detail: msg
		})
		return finish(false, 'failed', 'INVALID_SERIAL_LOG_NUMBER', msg)
	}

	// Step 9: Single-pass MTCLogEntry leaf hash reconstruction from X.509 TBS TLVs
	let entryHash: Uint8Array
	try {
		const spkiSha256 = await sha256(spkiTlv)
		const leafPreimage = concatBytes(
			new Uint8Array([0x00]),
			proof.extensionsWire,
			new Uint8Array([0x00, 0x01]),
			versionTlv,
			issuerTlv,
			validityTlv,
			subjectTlv,
			spkiAlgTlv,
			new Uint8Array([0x04, 0x20]),
			spkiSha256,
			tailAfterSpki
		)
		entryHash = await sha256(leafPreimage)
		entryHashHex = bytesToHex(entryHash)
		steps.push({
			step: 9,
			id: 'leaf-hash',
			status: 'pass',
			summary: `Reconstructed MTCLogEntry leaf hash (${entryHashHex.slice(0, 16)}…)`,
			detail: `SHA-256(0x00 || exts || 0x0001 || TBS[version..spki_hash..extensions]) = ${entryHashHex}`
		})
	} catch (err) {
		const msg = err instanceof Error ? err.message : String(err)
		steps.push({
			step: 9,
			id: 'leaf-hash',
			status: 'fail',
			summary: 'MTCLogEntry leaf reconstruction failed',
			detail: msg
		})
		return finish(false, 'failed', 'LEAF_HASH_ERROR', msg)
	}

	// Step 10: Evaluate RFC 9162 / PLANTS subtree inclusion proof
	let subtreeHash: Uint8Array
	try {
		const evaluated = await evaluateSubtreeInclusionProof(
			proof.start,
			proof.end,
			entryIdxBig,
			entryHash,
			proof.inclusionProof
		)
		subtreeHash = evaluated.subtreeHash
		subtreeHashHex = bytesToHex(subtreeHash)
		inclusionSteps = evaluated.steps
		steps.push({
			step: 10,
			id: 'inclusion-proof',
			status: 'pass',
			summary: `Computed subtree [${subtreeStart}, ${subtreeEnd}) root via ${inclusionSteps.length} SHA-256 step(s)`,
			detail: `Subtree root: ${subtreeHashHex}`
		})
	} catch (err) {
		const msg = err instanceof Error ? err.message : String(err)
		steps.push({
			step: 10,
			id: 'inclusion-proof',
			status: 'fail',
			summary: 'Merkle inclusion proof evaluation failed',
			detail: msg
		})
		return finish(false, 'failed', 'INCLUSION_PROOF_FAILED', msg)
	}

	// Step 11: Active Trusted Landmark fast path (0 asymmetric signatures on the leaf!)
	// Like rta-cli, only discover a landmark for a certificate without embedded cosignatures.
	const matchedLandmark =
		signatureCount === 0 &&
		input.cosigners.activeLandmarkSubtrees.find(
			(lm) =>
				lm.logNumber === logNumber &&
				BigInt(lm.start) === proof.start &&
				BigInt(lm.end) === proof.end
		)
	if (matchedLandmark) {
		if (nowUnix < matchedLandmark.expiryUnix) {
			const expectedHash = hexToBytes(matchedLandmark.subtreeHashHex)
			if (!bytesEqual(subtreeHash, expectedHash)) {
				steps.push({
					step: 11,
					id: 'landmark-match',
					status: 'fail',
					summary: `Computed subtree root does NOT match trusted Landmark #${matchedLandmark.landmarkNumber}`,
					detail: `Expected ${matchedLandmark.subtreeHashHex}, got ${subtreeHashHex}`
				})
				steps.push({
					step: 12,
					id: 'cosigner-quorum',
					status: 'skip',
					summary: 'Skipped (Landmark root mismatch aborted verification)'
				})
				return finish(
					false,
					'failed',
					'LANDMARK_SUBTREE_HASH_MISMATCH',
					'Reconstructed Merkle subtree hash does not match pinned Landmark root (certificate TBS was altered).'
				)
			}
			try {
				if (!loadEvidence) throw new Error('MISSING_LANDMARK_CHECKPOINT')
				const evidence = await loadEvidence(matchedLandmark)
				const checkpoint = await verifyC2spCheckpointText(
					evidence.checkpointText,
					input.cosigners,
					logNumber
				)
				if (!checkpoint.quorumMet) throw new Error('CHECKPOINT_QUORUM_NOT_MET')
				const consistency = await verifySubtreeConsistencyProof(
					checkpoint.parsed.treeSize,
					proof.start,
					proof.end,
					subtreeHash,
					checkpoint.parsed.rootHashBytes,
					evidence.consistencyProof
				)
				if (!consistency.valid) throw new Error(consistency.error ?? 'INVALID_CONSISTENCY_PROOF')
				caCosignerVerified = checkpoint.caVerified
				verifiedMirrorOrgs = checkpoint.verifiedMirrorOrgs
				asymmetricSignaturesVerified += checkpoint.signatures.filter((s) => s.signatureValid).length
			} catch (err) {
				const detail = err instanceof Error ? err.message : String(err)
				steps.push({
					step: 11,
					id: 'landmark-match',
					status: 'fail',
					summary: 'Landmark could not be confirmed against a cosigned checkpoint',
					detail
				})
				return finish(false, 'failed', 'LANDMARK_EVIDENCE_INVALID', detail)
			}
			landmarkNumber = matchedLandmark.landmarkNumber
			steps.push({
				step: 11,
				id: 'landmark-match',
				status: 'pass',
				summary: `Landmark #${matchedLandmark.landmarkNumber} matches the cosigned log (0 leaf signatures checked)`,
				detail: `Landmark valid until ${new Date(matchedLandmark.expiryUnix * 1000).toISOString()}`
			})
			steps.push({
				step: 12,
				id: 'cosigner-quorum',
				status: 'skip',
				summary:
					'Not required — Landmark-Relative fast path authenticated without per-cert signatures'
			})
			return finish(true, 'landmark-relative')
		}
		if (proof.signatures.length === 0) {
			steps.push({
				step: 11,
				id: 'landmark-match',
				status: 'fail',
				summary: `Matched Landmark #${matchedLandmark.landmarkNumber} has expired`,
				detail: `Expired at ${new Date(matchedLandmark.expiryUnix * 1000).toISOString()}`
			})
			return finish(
				false,
				'failed',
				'LANDMARK_EXPIRED',
				'Landmark expired and no standalone signatures present.'
			)
		}
	}

	steps.push({
		step: 11,
		id: 'landmark-match',
		status: 'skip',
		summary:
			'No matching active Landmark subtree — falling through to Standalone cosigner verification'
	})

	// Step 12: Standalone Cosigner Policy Verification (CA + >=2 independent Mirrors on Track A, >=1 on Track B)
	const logIdBytes = issuanceLogIdBytes(caParsed.caIdBytes, logNumber)
	const logOrigin = trustAnchorBytesToOrigin(logIdBytes)
	const requiredMirrors = input.cosigners.track === 'track-a' ? 2 : 1
	const verifiedOrgs = new Set<string>()
	const mirrorMap = new Map(
		input.cosigners.mirrorCosigners.map((m) => [m.cosignerIdRelOidHex.toLowerCase(), m])
	)

	for (const cs of proof.signatures) {
		const idHex = bytesToHex(cs.cosignerIdBytes).toLowerCase()
		const cosignerName = trustAnchorBytesToOrigin(cs.cosignerIdBytes)
		const signingMsg = encodeCosignedSubtreeSigningBytes({
			cosignerName,
			timestamp: 0n,
			logOrigin,
			start: proof.start,
			end: proof.end,
			subtreeHash
		})

		if (bytesEqual(cs.cosignerIdBytes, caParsed.caIdBytes)) {
			const ok = verifyMlDsa(
				caParsed.cosignerAlg,
				cs.signatureBytes,
				signingMsg,
				caParsed.cosignerPublicKey
			)
			asymmetricSignaturesVerified += 1
			if (ok) caCosignerVerified = true
		} else {
			const mirror = mirrorMap.get(idHex)
			if (!mirror) continue // Draft-09 §7.2 Step 12: ignore unrecognized / GREASE cosigners
			const mirrorPk = hexToBytes(mirror.publicKeyHex)
			const ok = verifyMlDsa(mirror.alg, cs.signatureBytes, signingMsg, mirrorPk)
			asymmetricSignaturesVerified += 1
			if (ok) verifiedOrgs.add(mirror.operatorOrg)
		}
	}

	verifiedMirrorOrgs = Array.from(verifiedOrgs)
	if (!caCosignerVerified || verifiedMirrorOrgs.length < requiredMirrors) {
		const detail = `CA verified: ${caCosignerVerified}; independent mirrors: ${verifiedMirrorOrgs.length}/${requiredMirrors} (${verifiedMirrorOrgs.join(', ') || 'none'})`
		steps.push({
			step: 12,
			id: 'cosigner-quorum',
			status: 'fail',
			summary: 'Standalone cosigner quorum not satisfied',
			detail
		})
		return finish(false, 'failed', 'INSUFFICIENT_COSIGNER_QUORUM', detail)
	}

	steps.push({
		step: 12,
		id: 'cosigner-quorum',
		status: 'pass',
		summary: `Standalone quorum met: CA + ${verifiedMirrorOrgs.length}/${requiredMirrors} independent mirrors (${caParsed.cosignerAlg})`,
		detail: `Verified mirror organizations: ${verifiedMirrorOrgs.join(', ')}`
	})
	return finish(true, 'standalone-cosigned')
}

/**
 * Parses and cryptographically verifies every signature line in a `c2sp.org/signed-note`
 * MTC checkpoint against the pinned `cosigners.json` CA and Mirror public keys.
 */
export async function verifyC2spCheckpointText(
	checkpointText: string,
	cosigners: MtcCosignersStatus,
	logNumber = cosigners.currentLogNumber
): Promise<{
	parsed: ParsedC2spCheckpoint
	signatures: VerifiedC2spSignature[]
	quorumMet: boolean
	caVerified: boolean
	verifiedMirrorOrgs: string[]
}> {
	const parsed = parseC2spCheckpoint(checkpointText)
	const caIdBytes = hexToBytes(cosigners.caIdRelOidHex)
	const logOrigin = trustAnchorBytesToOrigin(issuanceLogIdBytes(caIdBytes, logNumber))
	if (!trackAllowsLogNumber(cosigners.track, logNumber) || parsed.origin !== logOrigin) {
		throw new Error('CHECKPOINT_ORIGIN_MISMATCH')
	}
	const caOrigin = trustAnchorBytesToOrigin(caIdBytes)
	const caPk = hexToBytes(cosigners.caCosignerPublicKeyHex)
	const mirrorByOrigin = new Map(
		cosigners.mirrorCosigners.map((m) => [
			trustAnchorBytesToOrigin(hexToBytes(m.cosignerIdRelOidHex)),
			m
		])
	)

	const caSig = parsed.signatures.find((s) => s.signerName === caOrigin)
	const caTs = caSig?.timestampUnix ?? null

	const verified: VerifiedC2spSignature[] = []
	let caVerified = false
	const mirrorOrgs = new Set<string>()

	for (const sig of parsed.signatures) {
		const isCa = sig.signerName === caOrigin
		const mirror = !isCa ? mirrorByOrigin.get(sig.signerName) : undefined
		if (!isCa && !mirror) {
			verified.push({
				...sig,
				role: 'unknown',
				operatorOrg: null,
				keyIdMatches: false,
				signatureValid: false,
				skewSecondsFromCa: caTs !== null ? sig.timestampUnix - caTs : null,
				detail: 'Unrecognized cosigner origin (not in pinned cosigners.json)'
			})
			continue
		}

		const alg = isCa ? 'ML-DSA-44' : mirror!.alg === 'ML-DSA-65' ? 'ML-DSA-65' : 'ML-DSA-44'
		const pk = isCa ? caPk : hexToBytes(mirror!.publicKeyHex)
		const expectedKeyId = bytesToHex(await computeC2spCosignerKeyId(sig.signerName, pk, alg))
		const keyIdMatches = expectedKeyId.toLowerCase() === sig.keyIdHex.toLowerCase()
		const msg = encodeCosignedSubtreeSigningBytes({
			cosignerName: sig.signerName,
			timestamp: BigInt(sig.timestampUnix),
			logOrigin: parsed.origin,
			start: 0n,
			end: parsed.treeSize,
			subtreeHash: parsed.rootHashBytes
		})
		const signatureValid = keyIdMatches && verifyMlDsa(alg, sig.signatureBytes, msg, pk)
		const skew = caTs !== null ? sig.timestampUnix - caTs : null
		const skewOk = skew === null || Math.abs(skew) <= 300

		if (isCa && signatureValid) caVerified = true
		if (!isCa && signatureValid && skewOk && mirror) mirrorOrgs.add(mirror.operatorOrg)

		verified.push({
			...sig,
			role: isCa ? 'ca' : 'mirror',
			operatorOrg: isCa ? 'Rootance Authority' : mirror!.operatorOrg,
			keyIdMatches,
			signatureValid,
			skewSecondsFromCa: skew,
			detail: signatureValid
				? skewOk
					? `${alg} signature & 0x06 key ID verified`
					: `${alg} valid, witness clock skew (${skew}s) exceeds 300s`
				: keyIdMatches
					? `${alg} signature verification failed`
					: `Key ID mismatch (expected ${expectedKeyId})`
		})
	}

	const requiredMirrors = cosigners.track === 'track-a' ? 2 : 1
	const verifiedMirrorOrgs = Array.from(mirrorOrgs)
	return {
		parsed,
		signatures: verified,
		quorumMet: caVerified && verifiedMirrorOrgs.length >= requiredMirrors,
		caVerified,
		verifiedMirrorOrgs
	}
}
