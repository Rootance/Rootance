export {
	defaultLocale,
	htmlLang,
	isLocale,
	LOCALE_COOKIE,
	LOCALE_STORAGE_KEY,
	localeFullNames,
	localeNames,
	locales,
	matchLocale,
	normalizeLocale,
	resolveLocale,
	type Locale
} from './locales'
export { getCatalog, type Messages } from './messages'
export { getI18n, I18n, setI18n } from './state.svelte'
export { default as LocaleSwitcher } from './LocaleSwitcher.svelte'
