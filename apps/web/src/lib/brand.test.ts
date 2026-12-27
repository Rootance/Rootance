import { describe, expect, it } from 'vitest'
import { DOCS_BASE_URL, docUrl } from './brand'

describe('brand docUrl', () => {
	it('uses .md for English and .zh-CN.md for Simplified Chinese docs', () => {
		expect(docUrl('whitepaper', 'en')).toBe(`${DOCS_BASE_URL}/whitepaper.md`)
		expect(docUrl('whitepaper', 'zh')).toBe(`${DOCS_BASE_URL}/whitepaper.zh-CN.md`)
	})

	it('keeps api-reference.md English-only across locales', () => {
		expect(docUrl('api-reference', 'en')).toBe(`${DOCS_BASE_URL}/api-reference.md`)
		expect(docUrl('api-reference', 'zh')).toBe(`${DOCS_BASE_URL}/api-reference.md`)
	})

	it('appends optional anchors', () => {
		expect(docUrl('blueprint', 'zh', '#overview')).toBe(
			`${DOCS_BASE_URL}/blueprint.zh-CN.md#overview`
		)
	})
})
