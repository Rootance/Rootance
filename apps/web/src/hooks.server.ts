import type { Handle } from '@sveltejs/kit'
import { htmlLang, LOCALE_COOKIE, resolveLocale } from '$lib/i18n/locales'

export const handle: Handle = async ({ event, resolve }) => {
	const locale = resolveLocale(
		event.url.searchParams.get('lang'),
		event.cookies.get(LOCALE_COOKIE),
		event.request.headers.get('accept-language')
	)
	event.locals.locale = locale

	const response = await resolve(event, {
		transformPageChunk: ({ html }) => html.replace('%lang%', htmlLang(locale))
	})

	response.headers.set('X-Content-Type-Options', 'nosniff')
	response.headers.set('X-Frame-Options', 'DENY')
	response.headers.set('Referrer-Policy', 'strict-origin-when-cross-origin')
	response.headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
	if (event.url.protocol === 'https:') {
		response.headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
	}

	return response
}
