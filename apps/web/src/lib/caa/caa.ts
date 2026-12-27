import { CAA_HOST } from '$lib/brand'

export interface CaaPreview {
	normalized: string
	valid: boolean
	record: string
}

/**
 * Normalize and validate a DNS name locally for RFC 8659 CAA preview.
 * Strips URL scheme, path, port, and trailing dot so pasted URLs still work.
 */
export function normalizeDnsName(input: string): string {
	return input
		.trim()
		.toLowerCase()
		.replace(/^https?:\/\//, '')
		.split('/')[0]
		.replace(/:\d+$/, '')
		.replace(/\.$/, '')
}

export function isValidDnsName(name: string): boolean {
	if (!name || name.length > 253) return false
	const labels = name.split('.')
	if (labels.length < 2) return false
	if (/^\d+$/.test(labels[labels.length - 1])) return false
	return labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
}

export function buildCaaPreview(input: string, wildcard: boolean, host = CAA_HOST): CaaPreview {
	const normalized = normalizeDnsName(input)
	const valid = isValidDnsName(normalized)
	const tag = wildcard ? 'issuewild' : 'issue'
	const record = valid ? `${normalized}. IN CAA 0 ${tag} "${host}"` : ''
	return { normalized, valid, record }
}
