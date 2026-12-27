// See https://svelte.dev/docs/kit/types#app.d.ts
declare global {
	namespace App {
		interface Locals {
			locale: import('$lib/i18n/locales').Locale
		}
		interface Platform {
			env: Record<string, unknown>
			cf?: Record<string, unknown>
			ctx?: {
				waitUntil(promise: Promise<unknown>): void
				passThroughOnException(): void
			}
		}
	}
}

export {}
