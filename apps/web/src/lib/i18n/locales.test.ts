import { describe, expect, it } from 'vitest'
import { htmlLang, matchLocale, resolveLocale } from './locales'

describe('i18n locales', () => {
	it('matches English and Chinese variants', () => {
		expect(matchLocale('en')).toBe('en')
		expect(matchLocale('en-US')).toBe('en')
		expect(matchLocale('zh')).toBe('zh')
		expect(matchLocale('zh-CN')).toBe('zh')
		expect(matchLocale('zh-Hant-TW')).toBe('zh')
		expect(matchLocale('fr-FR')).toBeNull()
	})

	it('prioritizes query param over cookie and Accept-Language', () => {
		expect(resolveLocale('zh', 'en', 'en-US,en;q=0.9')).toBe('zh')
		expect(resolveLocale(null, 'zh', 'en-US,en;q=0.9')).toBe('zh')
		expect(resolveLocale(null, undefined, 'ja,zh-CN;q=0.8,en;q=0.5')).toBe('zh')
		expect(resolveLocale(null, undefined, 'fr-FR,de;q=0.8')).toBe('en')
	})

	it('formats html lang tags', () => {
		expect(htmlLang('en')).toBe('en')
		expect(htmlLang('zh')).toBe('zh-CN')
	})
})
