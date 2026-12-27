import { bytesEqual, concatBytes, utf8Decode, utf8Encode } from './bytes'
import type { DecodedSanList } from './types'

export const OID_ML_DSA_44 = new Uint8Array([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11])
export const OID_ML_DSA_65 = new Uint8Array([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12])
export const OID_ALG_MTC_PROOF = new Uint8Array([0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43])
export const OID_ALG_UNSIGNED_RFC9925 = new Uint8Array([
	0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x24
])
export const OID_EXT_MTC_CA_SHA256 = new Uint8Array([
	0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x26
])
export const OID_EXT_C2SP_MTC_LOG_PREFIX = new Uint8Array([
	0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xfa, 0x3d, 0x02, 0x02
])
export const OID_RDNA_TRUST_ANCHOR_ID = new Uint8Array([
	0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03
])
export const OID_COMMON_NAME = new Uint8Array([0x55, 0x04, 0x03])
export const OID_EXT_SKI = new Uint8Array([0x55, 0x1d, 0x0e])
export const OID_EXT_KEY_USAGE = new Uint8Array([0x55, 0x1d, 0x0f])
export const OID_EXT_SAN = new Uint8Array([0x55, 0x1d, 0x11])
export const OID_EXT_BASIC_CONSTRAINTS = new Uint8Array([0x55, 0x1d, 0x13])
export const OID_EXT_EKU = new Uint8Array([0x55, 0x1d, 0x25])
export const OID_EXT_AKI = new Uint8Array([0x55, 0x1d, 0x23])
export const OID_EXT_AIA = new Uint8Array([0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01])
export const OID_KP_SERVER_AUTH = new Uint8Array([0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])
export const OID_KP_CLIENT_AUTH = new Uint8Array([0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02])
export const OID_PKCS9_EXT_REQ = new Uint8Array([
	0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e
])

export const DER_ALG_ID_MTC_PROOF = new Uint8Array([
	0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43
])
export const DER_ALG_ID_UNSIGNED_RFC9925 = new Uint8Array([
	0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x24
])
export const DER_ALG_ID_ML_DSA_44 = new Uint8Array([
	0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11
])
export const DER_ALG_ID_ML_DSA_65 = new Uint8Array([
	0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12
])

export const ML_DSA_44_PK_BYTES = 1_312
export const ML_DSA_44_SIG_BYTES = 2_420
export const ML_DSA_65_PK_BYTES = 1_952
export const ML_DSA_65_SIG_BYTES = 3_309

export interface DerTlv {
	tag: number
	value: Uint8Array
	full: Uint8Array
}

/**
 * Strict minimal-length ASN.1 DER reader mirroring `crates/rta-core/src/csr.rs::DerReader`.
 */
export class DerReader {
	readonly buf: Uint8Array
	pos = 0

	constructor(buf: Uint8Array) {
		this.buf = buf
	}

	get remaining(): number {
		return this.buf.length - this.pos
	}

	get isEmpty(): boolean {
		return this.pos >= this.buf.length
	}

	nextTlv(): DerTlv {
		const start = this.pos
		if (this.pos + 2 > this.buf.length) {
			throw new Error('DER_EOF_TAG_LEN')
		}
		const tag = this.buf[this.pos]
		const lenByte = this.buf[this.pos + 1]
		this.pos += 2

		let len: number
		if ((lenByte & 0x80) === 0) {
			len = lenByte
		} else {
			const octets = lenByte & 0x7f
			if (octets === 0 || octets > 4 || this.pos + octets > this.buf.length) {
				throw new Error('DER_INVALID_LENGTH_OCTETS')
			}
			if (this.buf[this.pos] === 0x00) {
				throw new Error('DER_NON_CANONICAL_LEADING_ZERO_LEN')
			}
			len = 0
			for (let i = 0; i < octets; i += 1) {
				len = len * 256 + this.buf[this.pos]
				this.pos += 1
			}
			if (len < 128) {
				throw new Error('DER_NON_CANONICAL_SHORT_LEN')
			}
		}

		const end = this.pos + len
		if (end > this.buf.length) {
			throw new Error('DER_ELEMENT_TRUNCATED')
		}
		const value = this.buf.subarray(this.pos, end)
		this.pos = end
		return { tag, value, full: this.buf.subarray(start, end) }
	}

	expectTag(expected: number): DerTlv {
		const tlv = this.nextTlv()
		if (tlv.tag !== expected) {
			throw new Error(
				`DER_UNEXPECTED_TAG: expected 0x${expected.toString(16)}, got 0x${tlv.tag.toString(16)}`
			)
		}
		return tlv
	}
}

export function derTlv(tag: number, content: Uint8Array): Uint8Array {
	const len = content.length
	let header: Uint8Array
	if (len < 0x80) {
		header = new Uint8Array([tag, len])
	} else if (len <= 0xff) {
		header = new Uint8Array([tag, 0x81, len])
	} else if (len <= 0xffff) {
		header = new Uint8Array([tag, 0x82, (len >>> 8) & 0xff, len & 0xff])
	} else {
		header = new Uint8Array([tag, 0x83, (len >>> 16) & 0xff, (len >>> 8) & 0xff, len & 0xff])
	}
	return concatBytes(header, content)
}

export function derSeq(items: Uint8Array[]): Uint8Array {
	return derTlv(0x30, concatBytes(...items))
}

export function derSet(items: Uint8Array[]): Uint8Array {
	return derTlv(0x31, concatBytes(...items))
}

export function derOid(oidBytes: Uint8Array): Uint8Array {
	return derTlv(0x06, oidBytes)
}

export function derBitString(raw: Uint8Array, unusedBits = 0): Uint8Array {
	return derTlv(0x03, concatBytes(new Uint8Array([unusedBits]), raw))
}

export function derOctetString(raw: Uint8Array): Uint8Array {
	return derTlv(0x04, raw)
}

export function derUtf8String(text: string): Uint8Array {
	return derTlv(0x0c, utf8Encode(text))
}

export function encodeSpkiMlDsa44(pk: Uint8Array): Uint8Array {
	if (pk.length !== ML_DSA_44_PK_BYTES) {
		throw new Error(`INVALID_ML_DSA_44_PK_LEN: expected ${ML_DSA_44_PK_BYTES}, got ${pk.length}`)
	}
	return derSeq([DER_ALG_ID_ML_DSA_44, derBitString(pk, 0)])
}

/**
 * Builds an RFC 2986 + RFC 9881 minimal-DER `ML-DSA-44` PKCS#10 CSR signed with `signFn`.
 */
export function buildMlDsa44CsrDer(opts: {
	publicKey: Uint8Array
	commonName?: string
	dnsSans?: string[]
	uriSans?: string[]
	sign: (tbs: Uint8Array) => Uint8Array
}): Uint8Array {
	const subject = opts.commonName
		? derSeq([derSet([derSeq([derOid(OID_COMMON_NAME), derUtf8String(opts.commonName)])])])
		: new Uint8Array([0x30, 0x00])
	const spki = encodeSpkiMlDsa44(opts.publicKey)
	const sanItems: Uint8Array[] = []
	for (const d of opts.dnsSans ?? []) {
		sanItems.push(derTlv(0x82, utf8Encode(d)))
	}
	for (const u of opts.uriSans ?? []) {
		sanItems.push(derTlv(0x86, utf8Encode(u)))
	}
	const criParts: Uint8Array[] = [new Uint8Array([0x02, 0x01, 0x00]), subject, spki]
	if (sanItems.length > 0) {
		const sanExt = derSeq([derOid(OID_EXT_SAN), derOctetString(derSeq(sanItems))])
		const extReqAttr = derSeq([derOid(OID_PKCS9_EXT_REQ), derSet([derSeq([sanExt])])])
		criParts.push(derTlv(0xa0, extReqAttr))
	} else {
		criParts.push(derTlv(0xa0, new Uint8Array(0)))
	}
	const cri = derSeq(criParts)
	const sig = opts.sign(cri)
	if (sig.length !== ML_DSA_44_SIG_BYTES) {
		throw new Error(`INVALID_ML_DSA_44_CSR_SIG_LEN: ${sig.length}`)
	}
	return derSeq([cri, DER_ALG_ID_ML_DSA_44, derBitString(sig, 0)])
}

export function validateMinimalDerInteger(val: Uint8Array): void {
	if (val.length === 0) throw new Error('EMPTY_DER_INTEGER')
	if (val.length > 1) {
		if (val[0] === 0x00 && (val[1] & 0x80) === 0) {
			throw new Error('NON_MINIMAL_DER_INTEGER_LEADING_ZERO')
		}
		if (val[0] === 0xff && (val[1] & 0x80) !== 0) {
			throw new Error('NON_MINIMAL_DER_INTEGER_LEADING_FF')
		}
	}
}

export function parseDerPositiveU64(val: Uint8Array): bigint {
	validateMinimalDerInteger(val)
	if ((val[0] & 0x80) !== 0) throw new Error('NEGATIVE_DER_INTEGER')
	let start = 0
	if (val[0] === 0x00) start = 1
	if (val.length - start > 8) throw new Error('DER_INTEGER_EXCEEDS_U64')
	let acc = 0n
	for (let i = start; i < val.length; i += 1) {
		acc = (acc << 8n) | BigInt(val[i])
	}
	if (acc <= 0n) throw new Error('DER_INTEGER_NOT_POSITIVE')
	return acc
}

export function validateDerBitString(body: Uint8Array): Uint8Array {
	if (body.length === 0) throw new Error('EMPTY_BIT_STRING')
	const unused = body[0]
	if (unused > 7) throw new Error('INVALID_BIT_STRING_UNUSED_BITS')
	if (body.length === 1) {
		if (unused !== 0) throw new Error('NON_ZERO_UNUSED_ON_EMPTY_BIT_STRING')
		return body.subarray(1)
	}
	if (unused > 0) {
		const mask = (1 << unused) - 1
		if ((body[body.length - 1] & mask) !== 0) {
			throw new Error('NON_ZERO_TRAILING_BITS_IN_BIT_STRING')
		}
	}
	return body.subarray(1)
}

export function oidBytesToDotted(oid: Uint8Array): string {
	if (oid.length === 0) throw new Error('EMPTY_OID')
	const first = oid[0]
	const arcs: bigint[] = [BigInt(Math.floor(first / 40)), BigInt(first % 40)]
	let pos = 1
	while (pos < oid.length) {
		if (oid[pos] === 0x80) throw new Error('NON_MINIMAL_OID_ARC')
		let acc = 0n
		let cont = true
		while (cont) {
			if (pos >= oid.length) throw new Error('TRUNCATED_OID_ARC')
			const b = oid[pos]
			pos += 1
			acc = (acc << 7n) | BigInt(b & 0x7f)
			cont = (b & 0x80) !== 0
		}
		arcs.push(acc)
	}
	return arcs.map((a) => a.toString()).join('.')
}

export function decodeRelativeOidArcs(relOid: Uint8Array): bigint[] {
	if (relOid.length === 0 || relOid.length > 32) {
		throw new Error('INVALID_RELATIVE_OID_LEN')
	}
	const arcs: bigint[] = []
	let pos = 0
	while (pos < relOid.length) {
		if (relOid[pos] === 0x80) throw new Error('NON_MINIMAL_RELATIVE_OID_ARC')
		let acc = 0n
		let cont = true
		while (cont) {
			if (pos >= relOid.length) throw new Error('TRUNCATED_RELATIVE_OID_ARC')
			const b = relOid[pos]
			pos += 1
			acc = (acc << 7n) | BigInt(b & 0x7f)
			cont = (b & 0x80) !== 0
		}
		arcs.push(acc)
	}
	return arcs
}

export function encodeRelativeOidArcs(arcs: Array<number | bigint>): Uint8Array {
	const out: number[] = []
	for (const raw of arcs) {
		let v = BigInt(raw)
		if (v < 0n) throw new Error('NEGATIVE_RELATIVE_OID_ARC')
		const chunks: number[] = [Number(v & 0x7fn)]
		v >>= 7n
		while (v > 0n) {
			chunks.push(Number(v & 0x7fn) | 0x80)
			v >>= 7n
		}
		chunks.reverse()
		out.push(...chunks)
	}
	return new Uint8Array(out)
}

export function parseX509TimeToUnix(tlv: DerTlv): number {
	const s = utf8Decode(tlv.value)
	let year: number
	let rest: string
	if (tlv.tag === 0x17) {
		// UTCTime: YYMMDDHHMMSSZ
		if (!/^\d{12}Z$/.test(s)) throw new Error('INVALID_UTC_TIME')
		const yy = Number.parseInt(s.slice(0, 2), 10)
		year = yy >= 50 ? 1900 + yy : 2000 + yy
		rest = s.slice(2, 12)
	} else if (tlv.tag === 0x18) {
		// GeneralizedTime: YYYYMMDDHHMMSSZ
		if (!/^\d{14}Z$/.test(s)) throw new Error('INVALID_GENERALIZED_TIME')
		year = Number.parseInt(s.slice(0, 4), 10)
		rest = s.slice(4, 14)
	} else {
		throw new Error('UNEXPECTED_TIME_TAG')
	}
	const month = Number.parseInt(rest.slice(0, 2), 10)
	const day = Number.parseInt(rest.slice(2, 4), 10)
	const hour = Number.parseInt(rest.slice(4, 6), 10)
	const min = Number.parseInt(rest.slice(6, 8), 10)
	const sec = Number.parseInt(rest.slice(8, 10), 10)
	const ms = Date.UTC(year, month - 1, day, hour, min, sec)
	if (Number.isNaN(ms)) throw new Error('INVALID_TIME_COMPONENTS')
	return Math.floor(ms / 1000)
}

export function parseValiditySeq(valBody: Uint8Array): {
	notBeforeUnix: number
	notAfterUnix: number
} {
	const r = new DerReader(valBody)
	const nb = parseX509TimeToUnix(r.nextTlv())
	const na = parseX509TimeToUnix(r.nextTlv())
	if (!r.isEmpty) throw new Error('TRAILING_BYTES_IN_VALIDITY')
	return { notBeforeUnix: nb, notAfterUnix: na }
}

export interface ParsedExtension {
	oidBytes: Uint8Array
	oidDotted: string
	critical: boolean
	valueOctets: Uint8Array
}

export function parseX509ExtensionSeq(extBody: Uint8Array): ParsedExtension {
	const r = new DerReader(extBody)
	const oidTlv = r.expectTag(0x06)
	let critical = false
	const next = r.nextTlv()
	let valOctets: Uint8Array
	if (next.tag === 0x01) {
		if (next.value.length !== 1 || (next.value[0] !== 0x00 && next.value[0] !== 0xff)) {
			throw new Error('INVALID_DER_BOOLEAN_IN_EXTENSION')
		}
		critical = next.value[0] === 0xff
		if (!critical) throw new Error('DER_DEFAULT_FALSE_CRITICAL_FORBIDDEN')
		valOctets = r.expectTag(0x04).value
	} else if (next.tag === 0x04) {
		valOctets = next.value
	} else {
		throw new Error('MALFORMED_X509_EXTENSION')
	}
	if (!r.isEmpty) throw new Error('TRAILING_BYTES_IN_X509_EXTENSION')
	return {
		oidBytes: oidTlv.value,
		oidDotted: oidBytesToDotted(oidTlv.value),
		critical,
		valueOctets: valOctets
	}
}

export function parseSanExtension(octets: Uint8Array): DecodedSanList {
	const outer = new DerReader(octets)
	const seq = outer.expectTag(0x30)
	if (!outer.isEmpty) throw new Error('TRAILING_BYTES_IN_SAN')
	const r = new DerReader(seq.value)
	const sans: DecodedSanList = { dns: [], ips: [], uris: [], emails: [] }
	while (!r.isEmpty) {
		const gn = r.nextTlv()
		if (gn.tag === 0x82) {
			sans.dns.push(utf8Decode(gn.value))
		} else if (gn.tag === 0x86) {
			sans.uris.push(utf8Decode(gn.value))
		} else if (gn.tag === 0x81) {
			sans.emails.push(utf8Decode(gn.value))
		} else if (gn.tag === 0x87) {
			if (gn.value.length === 4) {
				sans.ips.push(Array.from(gn.value).join('.'))
			} else if (gn.value.length === 16) {
				const groups: string[] = []
				for (let i = 0; i < 16; i += 2) {
					groups.push(((gn.value[i] << 8) | gn.value[i + 1]).toString(16))
				}
				sans.ips.push(groups.join(':'))
			}
		}
	}
	return sans
}

export function parseEkuExtension(octets: Uint8Array): string[] {
	const outer = new DerReader(octets)
	const seq = outer.expectTag(0x30)
	if (!outer.isEmpty) throw new Error('TRAILING_BYTES_IN_EKU')
	const r = new DerReader(seq.value)
	const oids: string[] = []
	while (!r.isEmpty) {
		oids.push(oidBytesToDotted(r.expectTag(0x06).value))
	}
	return oids
}

export function parseTrustAnchorDn(dnBody: Uint8Array): Uint8Array {
	const r = new DerReader(dnBody)
	const setTlv = r.expectTag(0x31)
	if (!r.isEmpty) throw new Error('EXPECTED_SINGLE_RDN_TRUST_ANCHOR_ID')
	const sr = new DerReader(setTlv.value)
	const atv = sr.expectTag(0x30)
	if (!sr.isEmpty) throw new Error('EXPECTED_SINGLE_ATV_TRUST_ANCHOR_ID')
	const ar = new DerReader(atv.value)
	const oid = ar.expectTag(0x06)
	if (!bytesEqual(oid.value, OID_RDNA_TRUST_ANCHOR_ID)) {
		throw new Error('EXPECTED_ID_RDNA_TRUST_ANCHOR_ID')
	}
	const val = ar.expectTag(0x0d)
	if (!ar.isEmpty) throw new Error('TRAILING_BYTES_IN_TRUST_ANCHOR_ATV')
	decodeRelativeOidArcs(val.value)
	return val.value
}

export function parseCommonNameFromDn(dnBody: Uint8Array): string | null {
	if (dnBody.length === 0) return null
	const r = new DerReader(dnBody)
	while (!r.isEmpty) {
		const setTlv = r.expectTag(0x31)
		const sr = new DerReader(setTlv.value)
		while (!sr.isEmpty) {
			const atv = sr.expectTag(0x30)
			const ar = new DerReader(atv.value)
			const oid = ar.expectTag(0x06)
			const str = ar.nextTlv()
			if (bytesEqual(oid.value, OID_COMMON_NAME)) {
				return utf8Decode(str.value)
			}
		}
	}
	return null
}

export function spkiAlgOidToName(oidDotted: string): string {
	if (oidDotted === '2.16.840.1.101.3.4.3.17') return 'ML-DSA-44'
	if (oidDotted === '2.16.840.1.101.3.4.3.18') return 'ML-DSA-65'
	if (oidDotted === '2.16.840.1.101.3.4.3.19') return 'ML-DSA-87'
	return oidDotted
}

export function extractSpkiAlgAndKeyBytes(spkiDer: Uint8Array): {
	algTlv: Uint8Array
	algOidDotted: string
	algName: string
	keyBytes: Uint8Array
} {
	const outer = new DerReader(spkiDer)
	const spkiBody = outer.expectTag(0x30)
	if (!outer.isEmpty) throw new Error('TRAILING_BYTES_IN_SPKI_DER')
	const r = new DerReader(spkiBody.value)
	const algSeq = r.expectTag(0x30)
	const ar = new DerReader(algSeq.value)
	const oid = ar.expectTag(0x06)
	const isMlDsa44 = bytesEqual(oid.value, OID_ML_DSA_44)
	const isMlDsa65 = bytesEqual(oid.value, OID_ML_DSA_65)
	if ((isMlDsa44 || isMlDsa65) && !ar.isEmpty) {
		throw new Error('RFC9881_ML_DSA_SPKI_PARAMETERS_MUST_BE_ABSENT')
	}
	const bs = r.expectTag(0x03)
	if (!r.isEmpty) throw new Error('EXTRA_FIELDS_IN_SPKI_SEQ')
	const keyBytes = validateDerBitString(bs.value)
	if (bs.value[0] !== 0 || keyBytes.length === 0) {
		throw new Error('INVALID_SPKI_BIT_STRING')
	}
	if (isMlDsa44 && keyBytes.length !== ML_DSA_44_PK_BYTES) {
		throw new Error('INVALID_ML_DSA_44_LEAF_SPKI_KEY_LEN')
	}
	if (isMlDsa65 && keyBytes.length !== ML_DSA_65_PK_BYTES) {
		throw new Error('INVALID_ML_DSA_65_LEAF_SPKI_KEY_LEN')
	}
	const algOidDotted = oidBytesToDotted(oid.value)
	return {
		algTlv: algSeq.full,
		algOidDotted,
		algName: spkiAlgOidToName(algOidDotted),
		keyBytes
	}
}
