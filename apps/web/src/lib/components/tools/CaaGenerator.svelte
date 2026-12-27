<script lang="ts">
	import { docUrl } from '$lib/brand'
	import { buildCaaPreview } from '$lib/caa/caa'
	import { Card, Checkbox, CopyButton, Input } from '$lib/components/ui'
	import ArrowLeft from '$lib/components/ui/icons/ArrowLeft.svelte'
	import ArrowUpRight from '$lib/components/ui/icons/ArrowUpRight.svelte'
	import { getI18n } from '$lib/i18n'

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const locale = $derived(i18n.locale)

	let domainInput = $state('example.com')
	let wildcard = $state(false)

	const preview = $derived(buildCaaPreview(domainInput, wildcard))
	const errorMessage = $derived(preview.valid ? '' : m.tool.invalid)
</script>

<div class="rta-container min-h-[65vh] py-[clamp(36px,5vw,80px)]">
	<a
		href="/#scenarios"
		class="mb-6 inline-flex items-center gap-2 py-[5px] text-[0.93rem] font-[550] text-silver no-underline transition-colors hover:text-bone hover:underline hover:underline-offset-4"
	>
		<ArrowLeft class="size-4" />
		<span>{m.tool.home}</span>
	</a>

	<h1 class="mb-4 text-[clamp(1.8rem,3vw,2.4rem)] leading-[1.22] text-bone">{m.tool.caa}</h1>
	<p class="mb-8 max-w-[72ch] text-silver">{m.tool.caaIntro}</p>

	<Card id="caa" class="mt-6 mb-4 scroll-mt-[calc(var(--nav-h)+20px)] p-[22px] max-[40rem]:p-3.5">
		<div
			class="grid grid-cols-[minmax(0,260px)_minmax(0,1fr)] items-end gap-5 max-[768px]:grid-cols-1"
		>
			<div class="flex min-w-0 flex-col gap-1.5">
				<label for="caa-domain" class="font-mono text-[0.8125rem] text-silver">
					{m.tool.label}
				</label>
				<Input
					id="caa-domain"
					type="text"
					bind:value={domainInput}
					placeholder="example.com"
					autocapitalize="none"
					spellcheck={false}
					aria-invalid={!preview.valid}
					aria-describedby="caa-error caa-hint"
				/>
			</div>

			<div class="min-w-0">
				<div
					class="mb-1.5 flex flex-wrap items-center justify-between gap-3 max-[40rem]:flex-col max-[40rem]:items-start"
				>
					<span class="font-mono text-[0.8125rem] text-silver">{m.tool.recordLabel}</span>
					<Checkbox id="caa-wild" bind:checked={wildcard} label={m.tool.wild} />
				</div>

				<div
					class="flex min-h-10 max-w-full min-w-0 items-center justify-between gap-3 rounded-[var(--radius-rta)] border border-line-strong bg-basalt-deep py-1.5 pr-2.5 pl-3.5 max-[40rem]:flex-col max-[40rem]:items-stretch"
				>
					<code
						id="caa-output"
						aria-live="polite"
						class="min-w-0 flex-1 rta-scrollbar overflow-x-auto py-1 font-mono text-sm whitespace-nowrap text-bone"
					>
						{preview.record}
					</code>
					<CopyButton
						text={preview.record}
						srContext={m.ui.copyCtxCaa.trim()}
						disabled={!preview.valid}
					/>
				</div>
			</div>
		</div>

		{#if errorMessage}
			<p id="caa-error" role="alert" class="mt-3.5 text-sm text-coral-soft">{errorMessage}</p>
		{:else}
			<p id="caa-error" role="alert" class="sr-only"></p>
		{/if}

		<p id="caa-hint" class="mt-3 text-[0.8125rem] leading-[1.55] text-silver">{m.tool.hint}</p>
	</Card>

	<a
		href={docUrl('user-guide', locale)}
		class="inline-flex items-center gap-1.5 py-[5px] text-[0.93rem] font-[550] text-bone no-underline hover:underline hover:underline-offset-4"
	>
		<span>{m.tool.guide}</span>
		<ArrowUpRight class="text-slate" />
	</a>
</div>
