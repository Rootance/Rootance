import type { Locale } from '$lib/i18n/locales'

export const SITE_ORIGIN = 'https://rootance.org'
export const TESTNET_ORIGIN = 'https://testnet.rootance.net'
export const CAA_HOST = 'rootance.org'
export const GITHUB_REPO_URL = 'https://github.com/Rootance/rootance'
export const GITHUB_BRAND_URL = `${GITHUB_REPO_URL}/tree/main/brand`
export const DOCS_BASE_URL = `${GITHUB_REPO_URL}/blob/main/docs`
export const X_URL = 'https://x.com/Rootance'
export const CHROME_CRP_POLICY_URL = 'https://googlechrome.github.io/chromerootprogram/crp/policy/'
export const CHROME_CQRP_POLICY_URL =
	'https://googlechrome.github.io/chromerootprogram/cqrp/policy/'

export type DocSlug =
	| 'whitepaper'
	| 'blueprint'
	| 'user-guide'
	| 'api-reference'
	| 'account-id-design'
	| 'governance-and-roles'
	| 'master-key-custody-explained'
	| 'merkle-tree-certificates'
	| 'pq-tkd'
	| 'trusted-time-and-randomness-beacon'
	| 'verifiable-records'

/**
 * Resolve a repository documentation URL for the active locale.
 * `api-reference.md` is English-only; every other guide has a `.zh-CN.md` peer.
 */
export function docUrl(slug: DocSlug, locale: Locale, anchor = ''): string {
	const suffix = locale === 'zh' && slug !== 'api-reference' ? '.zh-CN.md' : '.md'
	return `${DOCS_BASE_URL}/${slug}${suffix}${anchor}`
}
