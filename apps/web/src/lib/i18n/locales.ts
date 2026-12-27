// Pure locale registry and detection (safe for hooks.server.ts and unit tests).

export const locales = ['en', 'zh'] as const

export type Locale = (typeof locales)[number]

export const defaultLocale: Locale = 'en'

export const localeNames: Record<Locale, string> = {
	en: 'EN',
	zh: '中文'
}

export const localeFullNames: Record<Locale, string> = {
	en: 'English',
	zh: '简体中文'
}

export const LOCALE_COOKIE = 'rta_locale'
export const LOCALE_STORAGE_KEY = 'rta_lang'

export function htmlLang(locale: Locale): 'en' | 'zh-CN' {
	return locale === 'zh' ? 'zh-CN' : 'en'
}

export function isLocale(value: unknown): value is Locale {
	return typeof value === 'string' && (locales as readonly string[]).includes(value)
}

/**
 * Match a BCP-47 tag, query param, or stored preference to a supported locale.
 * Every Chinese tag (`zh`, `zh-CN`, `zh-Hans`, `zh-TW`, ...) maps to `zh`.
 */
export function matchLocale(value: string | null | undefined): Locale | null {
	if (!value) return null
	const tag = value.trim().toLowerCase()
	if (!tag) return null
	const primary = tag.split(/[-_]/)[0]
	if (primary === 'zh') return 'zh'
	if (primary === 'en') return 'en'
	return null
}

export function normalizeLocale(value: string | null | undefined): Locale {
	return matchLocale(value) ?? defaultLocale
}

/**
 * Resolve the visitor's locale in strict priority order:
 * 1. Explicit `?lang=` query parameter (preserves shareable bilingual links)
 * 2. Persisted `rta_locale` cookie
 * 3. Browser `Accept-Language` header
 * 4. Default `'en'`
 */
export function resolveLocale(
	queryParam: string | null | undefined,
	cookie: string | undefined,
	acceptLanguage: string | null | undefined
): Locale {
	return (
		matchLocale(queryParam) ??
		matchLocale(cookie) ??
		matchAcceptLanguage(acceptLanguage) ??
		defaultLocale
	)
}

function matchAcceptLanguage(header: string | null | undefined): Locale | null {
	if (!header) return null
	const ranked = header
		.split(',')
		.map((part) => {
			const [tag, q] = part.trim().split(';q=')
			const weight = q ? Number(q) : 1
			return { tag, q: Number.isFinite(weight) ? weight : 0 }
		})
		.sort((a, b) => b.q - a.q)

	for (const { tag } of ranked) {
		const match = matchLocale(tag)
		if (match) return match
	}
	return null
}
