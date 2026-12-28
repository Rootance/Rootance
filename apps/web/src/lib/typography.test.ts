import { readdirSync, readFileSync, statSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

const SRC_DIR = path.resolve(import.meta.dirname, '..')

const ALLOWED_CSS_FONT_VARS = new Set([
	'var(--text-xs)',
	'var(--text-sm)',
	'var(--text-base)',
	'var(--text-lg)',
	'var(--text-xl)',
	'var(--text-2xl)',
	'var(--text-3xl)',
	'var(--text-4xl)',
	'var(--text-5xl)',
	'var(--text-6xl)',
	'var(--text-7xl)',
	'var(--text-8xl)',
	'var(--text-9xl)'
])

function walk(dir: string, exts: Set<string>, out: string[] = []): string[] {
	for (const entry of readdirSync(dir)) {
		const full = path.join(dir, entry)
		const st = statSync(full)
		if (st.isDirectory()) {
			walk(full, exts, out)
		} else if (exts.has(path.extname(entry))) {
			out.push(full)
		}
	}
	return out
}

describe('typography design system guardrails', () => {
	const files = walk(SRC_DIR, new Set(['.svelte', '.css', '.html']))

	it('forbids arbitrary Tailwind font-size utilities in templates', () => {
		const arbitraryFontSizeRe =
			/(?:^|[\s"'`:])text-(?:\[(?:length:)?(?:[\d.]+(?:px|rem|em|vw|vh|ch|%)|clamp\([^)]+\)|calc\([^)]+\)|min\([^)]+\)|max\([^)]+\))\]|\(length:[^)]+\))/g
		const violations: string[] = []

		for (const file of files) {
			const rel = path.relative(SRC_DIR, file)
			const lines = readFileSync(file, 'utf8').split('\n')
			lines.forEach((line, idx) => {
				const matches = line.match(arbitraryFontSizeRe)
				if (matches) {
					violations.push(`${rel}:${idx + 1}: ${matches.map((m) => m.trim()).join(', ')}`)
				}
			})
		}

		expect(violations).toEqual([])
	})

	it('restricts CSS font-size declarations to Tailwind --text-* tokens', () => {
		const cssFontSizeRe = /\bfont-size\s*:\s*([^;}\n]+)/g
		const violations: string[] = []

		for (const file of files) {
			const rel = path.relative(SRC_DIR, file)
			const lines = readFileSync(file, 'utf8').split('\n')
			lines.forEach((line, idx) => {
				for (const match of line.matchAll(cssFontSizeRe)) {
					const val = match[1].trim()
					if (!ALLOWED_CSS_FONT_VARS.has(val)) {
						violations.push(`${rel}:${idx + 1}: font-size: ${val}`)
					}
				}
			})
		}

		expect(violations).toEqual([])
	})

	it('keeps inline SVG font-size attributes legible (>= 12px on 340px mobile width)', () => {
		const svgBlockRe = /<svg\b[^>]*viewBox="0 0 (\d+(?:\.\d+)?) \d+(?:\.\d+)?"[\s\S]*?<\/svg>/g
		const svgFontRe = /\bfont-size="(\d+(?:\.\d+)?)"/g
		const violations: string[] = []

		for (const file of files) {
			if (!file.endsWith('.svelte')) continue
			const rel = path.relative(SRC_DIR, file)
			const content = readFileSync(file, 'utf8')
			for (const svgMatch of content.matchAll(svgBlockRe)) {
				const viewBoxWidth = Number(svgMatch[1])
				for (const fontMatch of svgMatch[0].matchAll(svgFontRe)) {
					const fontSize = Number(fontMatch[1])
					const renderedAtMobile = (fontSize * 340) / viewBoxWidth
					if (fontSize < 12 || renderedAtMobile < 12) {
						violations.push(
							`${rel}: SVG font-size="${fontSize}" in viewBox width ${viewBoxWidth} renders at ${renderedAtMobile.toFixed(1)}px on 340px`
						)
					}
				}
			}
		}

		expect(violations).toEqual([])
	})
})
