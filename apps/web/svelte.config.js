import adapter from '@sveltejs/adapter-cloudflare'

/** @type {import('@sveltejs/kit').Config} */
const config = {
	compilerOptions: {
		// Force Svelte 5 runes mode for project files, excluding dependencies.
		runes: ({ filename }) => (filename.split(/[/\\]/).includes('node_modules') ? undefined : true),
		// SvelteKit 2.70.x generates `.svelte-kit/generated/root.svelte` with `{@const}`,
		// which Svelte 5.62+ deprecates in runes mode (`const_tag_deprecated`).
		warningFilter: (warning) =>
			!(
				warning.code === 'const_tag_deprecated' &&
				/(?:^|[/\\])\.svelte-kit[/\\]generated[/\\]root\.svelte$/.test(warning.filename ?? '')
			)
	},
	kit: {
		adapter: adapter(),
		csp: {
			mode: 'auto',
			directives: {
				'default-src': ['self'],
				'script-src': ['self'],
				'style-src': ['self', 'unsafe-inline'],
				'img-src': ['self', 'data:'],
				'font-src': ['self'],
				'connect-src': ['self'],
				'worker-src': ['self', 'blob:'],
				'frame-ancestors': ['none'],
				'base-uri': ['self'],
				'form-action': ['self'],
				'object-src': ['none']
			}
		}
	}
}

export default config
