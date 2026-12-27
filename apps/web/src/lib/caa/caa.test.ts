import { describe, expect, it } from 'vitest'
import { buildCaaPreview, isValidDnsName, normalizeDnsName } from './caa'

describe('DNS CAA generator', () => {
	it('normalizes pasted URLs and trailing dots', () => {
		expect(normalizeDnsName('  HTTPS://Example.COM:443/path/to/page  ')).toBe('example.com')
		expect(normalizeDnsName('sub.example.org.')).toBe('sub.example.org')
	})

	it('validates DNS labels and rejects wildcards or bare TLDs', () => {
		expect(isValidDnsName('example.com')).toBe(true)
		expect(isValidDnsName('api-1.test.example.org')).toBe(true)
		expect(isValidDnsName('localhost')).toBe(false)
		expect(isValidDnsName('*.example.com')).toBe(false)
		expect(isValidDnsName('127.0.0.1')).toBe(false)
		expect(isValidDnsName('-bad.example.com')).toBe(false)
	})

	it('formats issue and issuewild CAA records', () => {
		expect(buildCaaPreview('example.com', false)).toEqual({
			normalized: 'example.com',
			valid: true,
			record: 'example.com. IN CAA 0 issue "rootance.org"'
		})
		expect(buildCaaPreview('https://app.example.org/', true)).toEqual({
			normalized: 'app.example.org',
			valid: true,
			record: 'app.example.org. IN CAA 0 issuewild "rootance.org"'
		})
		expect(buildCaaPreview('*.example.com', true).valid).toBe(false)
	})
})
