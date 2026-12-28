<script lang="ts">
	import { docUrl } from '$lib/brand'
	import { Badge } from '$lib/components/ui'
	import ArrowDown from '$lib/components/ui/icons/ArrowDown.svelte'
	import ArrowRight from '$lib/components/ui/icons/ArrowRight.svelte'
	import ArrowUpRight from '$lib/components/ui/icons/ArrowUpRight.svelte'
	import { getI18n } from '$lib/i18n'
	import { inView } from '$lib/motion'

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const locale = $derived(i18n.locale)

	const listCls =
		'mt-auto flex list-none flex-wrap items-center gap-x-[26px] gap-y-2 p-0 pt-5 max-[48rem]:gap-x-5'
	const cardCls =
		'flex min-w-0 flex-col border border-t-2 border-line bg-titanium px-[clamp(18px,2.4vw,30px)] pt-6 pb-5'
</script>

<section
	id="scenarios"
	tabindex="-1"
	aria-labelledby="cases-title"
	class="border-t border-line rta-section"
>
	<div class="rta-container">
		<h2 id="cases-title" class="rta-h2">{m.arch.title}</h2>
		<p class="mt-3 max-w-[46rem] text-silver">{m.arch.lead}</p>

		<!-- One ledger forks into two isolated roots: solid gold (usable) and dashed silver (pending). -->
		<div class="mt-9 max-[48rem]:mt-7" {@attach inView()}>
			<p
				class="mx-auto flex w-fit items-center gap-3 border border-line-strong bg-basalt-deep px-5 py-3 text-[0.95rem] font-medium text-bone max-[48rem]:mx-0 max-[48rem]:w-full"
			>
				<span aria-hidden="true" class="grid grid-cols-3 gap-[3px]">
					{#each [0, 1, 2, 3, 4, 5, 6, 7, 8] as i (i)}
						<span class="size-[5px] {i === 4 || i === 8 ? 'bg-gold' : 'bg-silver'}"></span>
					{/each}
				</span>
				{m.arch.ledger}
			</p>

			<div class="rta-fork" aria-hidden="true">
				<span class="rta-fork-b"></span>
				<span class="rta-fork-a"></span>
				<span class="rta-fork-pkt rta-fork-pkt-b"></span>
				<span class="rta-fork-pkt rta-fork-pkt-a"></span>
			</div>

			<div class="grid grid-cols-2 gap-[clamp(16px,2.4vw,32px)] max-[48rem]:grid-cols-1">
				<article class="{cardCls} border-t-gold">
					<div class="mb-4 flex flex-wrap items-center justify-between gap-2">
						<span class="font-mono text-[0.825rem] text-gold">{m.arch.bTag}</span>
						<Badge tone="gold" mono={false}>{m.arch.bStatus}</Badge>
					</div>
					<h3 class="text-[1.4rem] leading-[1.3] text-bone">{m.arch.b}</h3>
					<p class="mt-2.5 text-silver">{m.arch.bDesc}</p>
					<p class="mt-3 text-silver">{m.arch.bExample}</p>
					<ul class={listCls}>
						<li>
							<a href={docUrl('pq-tkd', locale)} class="rta-link">
								<span>{m.arch.keys}</span>
								<ArrowUpRight class="rta-arrow-ne text-slate" />
							</a>
						</li>
						<li>
							<a href={docUrl('trusted-time-and-randomness-beacon', locale)} class="rta-link">
								<span>{m.arch.time}</span>
								<ArrowUpRight class="rta-arrow-ne text-slate" />
							</a>
						</li>
						<li>
							<a href={docUrl('verifiable-records', locale)} class="rta-link">
								<span>{m.arch.agent}</span>
								<ArrowUpRight class="rta-arrow-ne text-slate" />
							</a>
						</li>
					</ul>
				</article>

				<article class="{cardCls} [border-top-style:dashed] border-t-silver">
					<div class="mb-4 flex flex-wrap items-center justify-between gap-2">
						<span class="font-mono text-[0.825rem] text-silver">{m.arch.aTag}</span>
						<Badge tone="neutral" mono={false}>{m.arch.aStatus}</Badge>
					</div>
					<h3 class="text-[1.4rem] leading-[1.3] text-bone">{m.arch.a}</h3>
					<p class="mt-2.5 text-silver">{m.arch.aDesc}</p>
					<ul class={listCls}>
						<li>
							<a href={docUrl('merkle-tree-certificates', locale)} class="rta-link">
								<span>{m.arch.mtc}</span>
								<ArrowUpRight class="rta-arrow-ne text-slate" />
							</a>
						</li>
						<li>
							<a href="#roadmap" class="rta-link">
								<span>{m.arch.aLink}</span>
								<ArrowDown class="rta-arrow-s text-slate" />
							</a>
						</li>
						<li id="caa">
							<a href="/caa" class="rta-link">
								<span>{m.tool.caa}</span>
								<ArrowRight class="rta-arrow-e size-3.5 text-slate" />
							</a>
						</li>
					</ul>
				</article>
			</div>
		</div>
	</div>
</section>
