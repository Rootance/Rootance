import { browser } from '$app/environment'
import { getContext, setContext } from 'svelte'
import {
	defaultLocale,
	htmlLang,
	LOCALE_COOKIE,
	LOCALE_STORAGE_KEY,
	normalizeLocale,
	type Locale
} from './locales'
import { getCatalog, type Messages } from './messages'

const I18N_KEY = Symbol('rta-i18n')

/**
 * Request-scoped reactive i18n context. Created once in the root layout via
 * {@link setI18n} and read anywhere via {@link getI18n} so concurrent SSR
 * requests never share a locale.
 */
export class I18n {
	locale = $state<Locale>(defaultLocale)

	constructor(initial: Locale = defaultLocale) {
		this.locale = initial
	}

	get m(): Messages {
		return getCatalog(this.locale)
	}

	get htmlLang(): 'en' | 'zh-CN' {
		return htmlLang(this.locale)
	}

	/**
	 * Switch locale, persist via cookie + localStorage, sync `?lang=` in the
	 * address bar (preserving any `#hash`), and optionally wrap in a View
	 * Transition when motion is enabled.
	 */
	set(next: string, options: { animate?: boolean; updateUrl?: boolean } = {}) {
		const locale = normalizeLocale(next)
		if (locale === this.locale) return

		const commit = () => {
			this.locale = locale
		}

		if (
			browser &&
			options.animate &&
			typeof document !== 'undefined' &&
			'startViewTransition' in document &&
			typeof document.startViewTransition === 'function'
		) {
			document.startViewTransition(commit)
		} else {
			commit()
		}

		if (!browser) return

		document.cookie = `${LOCALE_COOKIE}=${locale}; path=/; max-age=31536000; samesite=lax`
		try {
			window.localStorage.setItem(LOCALE_STORAGE_KEY, locale)
		} catch {
			// storage may be unavailable in private browsing
		}

		if (options.updateUrl !== false) {
			try {
				// Local throwaway URL for history.replaceState, never read reactively.
				// eslint-disable-next-line svelte/prefer-svelte-reactivity
				const url = new URL(window.location.href)
				url.searchParams.set('lang', locale)
				window.history.replaceState(window.history.state, '', url)
			} catch {
				// ignore history errors in restricted contexts
			}
		}
	}
}

export function setI18n(initial: Locale): I18n {
	return setContext(I18N_KEY, new I18n(initial))
}

export function getI18n(): I18n {
	const i18n = getContext<I18n | undefined>(I18N_KEY)
	if (!i18n) throw new Error('getI18n() called outside of root +layout.svelte')
	return i18n
}
