const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder('utf-8', { fatal: false })

export function utf8Encode(str: string): Uint8Array {
	return textEncoder.encode(str)
}

export function utf8Decode(bytes: Uint8Array): string {
	return textDecoder.decode(bytes)
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
	let total = 0
	for (const p of parts) total += p.length
	const out = new Uint8Array(total)
	let offset = 0
	for (const p of parts) {
		out.set(p, offset)
		offset += p.length
	}
	return out
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
	if (a.length !== b.length) return false
	let diff = 0
	for (let i = 0; i < a.length; i += 1) {
		diff |= a[i] ^ b[i]
	}
	return diff === 0
}

export function bytesToHex(bytes: Uint8Array): string {
	let out = ''
	for (let i = 0; i < bytes.length; i += 1) {
		out += bytes[i].toString(16).padStart(2, '0')
	}
	return out
}

export function hexToBytes(hex: string): Uint8Array {
	const clean = hex.trim().replace(/^0x/i, '')
	if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
		throw new Error('INVALID_HEX_STRING')
	}
	const out = new Uint8Array(clean.length / 2)
	for (let i = 0; i < out.length; i += 1) {
		out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16)
	}
	return out
}

export function bytesToBase64(bytes: Uint8Array): string {
	if (typeof Buffer !== 'undefined') {
		return Buffer.from(bytes).toString('base64')
	}
	let bin = ''
	const chunk = 0x8000
	for (let i = 0; i < bytes.length; i += chunk) {
		bin += String.fromCharCode(...bytes.subarray(i, i + chunk))
	}
	return btoa(bin)
}

export function base64ToBytes(b64: string): Uint8Array {
	const clean = b64.replace(/\s+/g, '')
	if (typeof Buffer !== 'undefined') {
		return new Uint8Array(Buffer.from(clean, 'base64'))
	}
	const bin = atob(clean)
	const out = new Uint8Array(bin.length)
	for (let i = 0; i < bin.length; i += 1) {
		out[i] = bin.charCodeAt(i)
	}
	return out
}

export function bytesToBase64Url(bytes: Uint8Array): string {
	return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
}

export function base64UrlToBytes(b64u: string): Uint8Array {
	const pad = (4 - (b64u.length % 4)) % 4
	const b64 = b64u.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(pad)
	return base64ToBytes(b64)
}

export function toPem(label: string, der: Uint8Array): string {
	const b64 = bytesToBase64(der)
	const lines: string[] = [`-----BEGIN ${label}-----`]
	for (let i = 0; i < b64.length; i += 64) {
		lines.push(b64.slice(i, i + 64))
	}
	lines.push(`-----END ${label}-----`)
	return `${lines.join('\n')}\n`
}

export interface ParsedPemBlock {
	label: string
	der: Uint8Array
	properties: Record<string, string>
}

/**
 * Parses standard PEM or `application/pem-certificate-chain-with-properties` (RFC draft MTC
 * `trust_anchor_id` / `trust_anchor_groups` header lines preceding `-----BEGIN CERTIFICATE-----`).
 */
export function parsePemBlock(input: string): ParsedPemBlock {
	const normalized = input.replace(/\r\n/g, '\n').trim()
	const beginRe = /-----BEGIN ([A-Z0-9 ]+)-----/
	const m = beginRe.exec(normalized)
	if (!m) {
		throw new Error('NO_PEM_HEADER_FOUND')
	}
	const label = m[1]
	const preamble = normalized.slice(0, m.index).trim()
	const properties: Record<string, string> = {}
	if (preamble) {
		for (const line of preamble.split('\n')) {
			const idx = line.indexOf(':')
			if (idx > 0) {
				const k = line.slice(0, idx).trim()
				const v = line.slice(idx + 1).trim()
				if (k) properties[k] = v
			}
		}
	}
	const endMarker = `-----END ${label}-----`
	const startBody = m.index + m[0].length
	const endIdx = normalized.indexOf(endMarker, startBody)
	if (endIdx < 0) {
		throw new Error('MISSING_PEM_FOOTER')
	}
	const body = normalized.slice(startBody, endIdx).replace(/\s+/g, '')
	if (!body || !/^[A-Za-z0-9+/=]+$/.test(body)) {
		throw new Error('INVALID_PEM_BASE64')
	}
	return { label, der: base64ToBytes(body), properties }
}

export function u16be(val: number): Uint8Array {
	return new Uint8Array([(val >>> 8) & 0xff, val & 0xff])
}

export function u32be(val: number): Uint8Array {
	return new Uint8Array([(val >>> 24) & 0xff, (val >>> 16) & 0xff, (val >>> 8) & 0xff, val & 0xff])
}

export function u64be(val: bigint): Uint8Array {
	const out = new Uint8Array(8)
	let v = BigInt.asUintN(64, val)
	for (let i = 7; i >= 0; i -= 1) {
		out[i] = Number(v & 0xffn)
		v >>= 8n
	}
	return out
}

export function readU16be(bytes: Uint8Array, offset: number): number {
	return (bytes[offset] << 8) | bytes[offset + 1]
}

export function readU24be(bytes: Uint8Array, offset: number): number {
	return (bytes[offset] << 16) | (bytes[offset + 1] << 8) | bytes[offset + 2]
}

export function readU48be(bytes: Uint8Array, offset: number): bigint {
	return (
		(BigInt(bytes[offset]) << 40n) |
		(BigInt(bytes[offset + 1]) << 32n) |
		(BigInt(bytes[offset + 2]) << 24n) |
		(BigInt(bytes[offset + 3]) << 16n) |
		(BigInt(bytes[offset + 4]) << 8n) |
		BigInt(bytes[offset + 5])
	)
}

export function readU64be(bytes: Uint8Array, offset: number): bigint {
	let acc = 0n
	for (let i = 0; i < 8; i += 1) {
		acc = (acc << 8n) | BigInt(bytes[offset + i])
	}
	return acc
}

export function u64ToSerialHex(serial: bigint): string {
	return BigInt.asUintN(64, serial).toString(16).padStart(16, '0')
}
