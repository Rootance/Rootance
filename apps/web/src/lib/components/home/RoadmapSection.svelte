<script lang="ts">
	import { CHROME_CQRP_POLICY_URL, CHROME_CRP_POLICY_URL } from '$lib/brand'
	import { Disclosure } from '$lib/components/ui'
	import ArrowUpRight from '$lib/components/ui/icons/ArrowUpRight.svelte'
	import { getI18n } from '$lib/i18n'
	import { inView } from '$lib/motion'
	import { onMount } from 'svelte'

	const i18n = getI18n()
	const m = $derived(i18n.m)

	const DEADLINE_UTC = Date.UTC(2027, 2, 15)

	let daysRemaining = $state<number | null>(null)

	function refreshCountdown() {
		daysRemaining = Math.ceil((DEADLINE_UTC - Date.now()) / 86_400_000)
	}

	onMount(refreshCountdown)

	const countdownText = $derived.by(() => {
		if (daysRemaining === null || daysRemaining <= 0) return ''
		return daysRemaining === 1 ? m.road.day : m.road.days(daysRemaining)
	})

	const columns = $derived([
		{ title: m.road.ready, items: m.road.readyItems, done: true },
		{ title: m.road.next, items: m.road.nextItems, done: false }
	])
</script>

<section
	id="roadmap"
	tabindex="-1"
	aria-labelledby="roadmap-title"
	class="border-t border-line bg-basalt-alt rta-section"
>
	<div class="rta-container">
		<h2 id="roadmap-title" class="mb-8 rta-h2">{m.road.title}</h2>

		<div
			class="grid grid-cols-2 gap-[clamp(32px,6vw,90px)] max-[48rem]:grid-cols-1"
			{@attach inView()}
		>
			{#each columns as column (column.done)}
				<article>
					<h3 class="text-[1.28rem] leading-[1.35] text-bone max-[48rem]:text-[1.125rem]">
						{column.title}
					</h3>
					<ul class="mt-4 flex list-none flex-col p-0">
						{#each column.items as item, i (i)}
							<li class="flex gap-3.5 border-t border-line py-2.5 text-silver">
								<span
									aria-hidden="true"
									style="--i: {i / column.items.length}"
									class="mt-[0.5em] size-[9px] flex-none rounded-[1px] {column.done
										? 'rta-quorum-cell bg-gold'
										: 'border border-pin-idle'}"
								></span>
								<span>{item}</span>
							</li>
						{/each}
					</ul>
				</article>
			{/each}
		</div>

		<Disclosure
			summary={m.road.browser}
			onOpenChange={(open) => {
				if (open) refreshCountdown()
			}}
			class="mt-6 max-[48rem]:mt-4"
		>
			<p class="mb-4 max-w-[80ch] text-silver">{m.road.browserDesc}</p>
			<p class="mb-4 max-w-[80ch] text-silver">
				<time datetime="2027-03-15">{m.road.deadline}</time>
				{#if countdownText}
					<span class="ml-2 font-mono text-bone">{countdownText}</span>
				{/if}
			</p>
			<p class="mb-4 max-w-[80ch] text-silver">{m.road.policyNote}</p>
			<ul class="mt-5 flex list-none flex-wrap items-center gap-x-[26px] gap-y-3.5 p-0">
				<li>
					<a href={CHROME_CRP_POLICY_URL} class="rta-link">
						<span>{m.road.policy}</span>
						<ArrowUpRight class="rta-arrow-ne text-slate" />
					</a>
				</li>
				<li>
					<a href={CHROME_CQRP_POLICY_URL} class="rta-link">
						<span>{m.road.cqrpPolicy}</span>
						<ArrowUpRight class="rta-arrow-ne text-slate" />
					</a>
				</li>
			</ul>
		</Disclosure>

		<p class="mt-[26px] border-t border-line pt-6 text-[0.925rem] text-silver">{m.road.notice}</p>
	</div>
</section>
