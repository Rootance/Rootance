<script lang="ts">
	import { CopyButton } from '$lib/components/ui'
	import { cn } from '$lib/utils'

	interface Props {
		code: string
		label?: string
		srContext?: string
		id?: string
		class?: string
	}

	let { code, label = 'Shell', srContext = '', id, class: className }: Props = $props()
</script>

<div
	class={cn(
		'max-w-full min-w-0 rounded-[var(--radius-rta)] border border-line bg-basalt-deep px-4 py-3',
		className
	)}
>
	<div
		class="mb-2.5 flex items-center justify-between gap-3 border-b border-line pb-2 font-mono text-xs text-slate"
	>
		<span {id}>{label}</span>
		<CopyButton text={code} srContext={srContext || ` ${label}`} />
	</div>
	<!-- Keyboard-scrollable code region per WCAG 2.1.1 -->
	<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
	<pre
		tabindex="0"
		role="region"
		aria-label={label}
		class="m-0 max-w-full rta-scrollbar overflow-x-auto pb-1 font-mono text-[0.8125rem] leading-[1.65] whitespace-pre [tab-size:2] text-bone"><code
			class="font-mono">{code}</code
		></pre>
</div>
