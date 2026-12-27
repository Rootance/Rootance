<script lang="ts">
	import { CHROME_CQRP_POLICY_URL, CHROME_CRP_POLICY_URL } from '$lib/brand'
	import { Disclosure } from '$lib/components/ui'
	import ArrowUpRight from '$lib/components/ui/icons/ArrowUpRight.svelte'
	import { getI18n } from '$lib/i18n'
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

	const linkCls =
		'inline-flex items-center gap-1.5 py-[5px] text-[0.93rem] font-[550] text-bone no-underline hover:underline hover:underline-offset-4'
</script>

<section
	id="roadmap"
	tabindex="-1"
	aria-labelledby="roadmap-title"
	class="border-t border-line bg-basalt-alt py-[clamp(52px,5.7vw,90px)] max-[48rem]:py-[42px]"
>
	<div class="rta-container">
		<h2 id="roadmap-title" class="mb-8 text-[clamp(1.8rem,3vw,2.4rem)] leading-[1.22] text-bone">
			{m.road.title}
		</h2>

		<div class="grid grid-cols-2 gap-[clamp(32px,6vw,90px)] max-[48rem]:grid-cols-1">
			<article>
				<h3 class="text-[1.28rem] leading-[1.35] text-bone max-[48rem]:text-[1.125rem]">
					{m.road.ready}
				</h3>
				<p class="mt-3 text-silver">{m.road.readyDesc}</p>
			</article>
			<article>
				<h3 class="text-[1.28rem] leading-[1.35] text-bone max-[48rem]:text-[1.125rem]">
					{m.road.next}
				</h3>
				<p class="mt-3 text-silver">{m.road.nextDesc}</p>
			</article>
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
					<a href={CHROME_CRP_POLICY_URL} class={linkCls}>
						<span>{m.road.policy}</span>
						<ArrowUpRight class="text-slate" />
					</a>
				</li>
				<li>
					<a href={CHROME_CQRP_POLICY_URL} class={linkCls}>
						<span>{m.road.cqrpPolicy}</span>
						<ArrowUpRight class="text-slate" />
					</a>
				</li>
			</ul>
		</Disclosure>

		<p class="mt-[26px] border-t border-line pt-6 text-[0.925rem] text-silver">{m.road.notice}</p>
	</div>
</section>
