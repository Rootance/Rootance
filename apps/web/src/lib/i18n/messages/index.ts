import type { Locale } from '../locales'
import { en, type Messages } from './en'
import { zh } from './zh'

export type { Messages }

const catalogs: Record<Locale, Messages> = { en, zh }

export function getCatalog(locale: Locale): Messages {
	return catalogs[locale]
}
