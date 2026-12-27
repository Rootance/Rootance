<script lang="ts">
	import { docUrl } from '$lib/brand'
	import ArrowUpRight from '$lib/components/ui/icons/ArrowUpRight.svelte'
	import { getI18n } from '$lib/i18n'
	import HandshakeRace from './HandshakeRace.svelte'

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const locale = $derived(i18n.locale)

	const strengths = $derived([
		{ problem: m.why.pqProblem, title: m.why.pq, body: m.why.pqDesc },
		{ problem: m.why.sharedProblem, title: m.why.shared, body: m.why.sharedDesc },
		{ problem: m.why.compactProblem, title: m.why.compact, body: m.why.compactDesc }
	])
</script>

<!-- Keeps algorithm names and sizes such as ML-DSA-65 or 15–25 KB on one line. -->
{#snippet prose(text: string)}
	{#each text.split(/(ML-DSA-\d+|[\d.–]+ KB)/) as part, i (i)}{#if i % 2}<span
				class="whitespace-nowrap"
			>
				{part}
			</span>{:else}{part}{/if}{/each}
{/snippet}

<section
	id="why"
	tabindex="-1"
	aria-labelledby="why-title"
	class="border-t border-line bg-basalt-alt rta-section"
>
	<div class="rta-container">
		<div class="mb-9 flex flex-wrap items-end justify-between gap-x-10 gap-y-4 max-[48rem]:mb-7">
			<div>
				<h2 id="why-title" class="rta-h2">{m.why.title}</h2>
				<p class="mt-3 max-w-[46rem] text-silver">{m.why.lead}</p>
			</div>
			<a href={docUrl('whitepaper', locale)} class="rta-link">
				<span>{m.why.whitepaper}</span>
				<ArrowUpRight class="rta-arrow-ne text-slate" />
			</a>
		</div>

		<!-- Subgrid keeps problem, answer and detail aligned across the three columns. -->
		<div
			class="grid grid-cols-3 grid-rows-[auto_auto_auto] gap-x-[4vw] max-[48rem]:grid-cols-1 max-[48rem]:grid-rows-none max-[48rem]:gap-y-8"
		>
			{#each strengths as item, i (i)}
				<article
					style="--i: {i}"
					class="rta-reveal rta-rule row-span-3 grid grid-rows-subgrid gap-y-0 pt-5 max-[48rem]:row-span-1 max-[48rem]:block"
				>
					<p class="pb-4 text-[0.93rem] text-slate">{@render prose(item.problem)}</p>
					<h3 class="text-[1.28rem] leading-[1.35] text-bone max-[48rem]:text-[1.125rem]">
						{item.title}
					</h3>
					<p class="mt-2.5 text-silver">{@render prose(item.body)}</p>
				</article>
			{/each}
		</div>

		<div class="mt-11 max-[48rem]:mt-9">
			<HandshakeRace />
		</div>
	</div>
</section>
