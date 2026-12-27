<script lang="ts">
	import { docUrl } from '$lib/brand'
	import { Disclosure } from '$lib/components/ui'
	import ArrowDown from '$lib/components/ui/icons/ArrowDown.svelte'
	import ArrowRight from '$lib/components/ui/icons/ArrowRight.svelte'
	import ArrowUpRight from '$lib/components/ui/icons/ArrowUpRight.svelte'
	import { getI18n } from '$lib/i18n'

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const locale = $derived(i18n.locale)

	const linkCls =
		'inline-flex items-center gap-1.5 py-[5px] text-[0.93rem] font-[550] text-bone no-underline hover:underline hover:underline-offset-4'
</script>

<section
	id="scenarios"
	tabindex="-1"
	aria-labelledby="cases-title"
	class="border-t border-line py-[clamp(52px,5.7vw,90px)] max-[48rem]:py-[42px]"
>
	<div class="rta-container">
		<h2 id="cases-title" class="mb-8 text-[clamp(1.8rem,3vw,2.4rem)] leading-[1.22] text-bone">
			{m.arch.title}
		</h2>

		<div class="grid grid-cols-2 gap-[clamp(32px,6vw,90px)] max-[48rem]:grid-cols-1">
			<article>
				<p class="mb-2.5 font-mono text-[0.825rem] text-silver">{m.arch.bTag}</p>
				<h3 class="text-[1.28rem] leading-[1.35] text-bone max-[48rem]:text-[1.125rem]">
					{m.arch.b}
				</h3>
				<p class="mt-3 text-silver">{m.arch.bDesc}</p>
				<ul
					class="mt-5 flex list-none flex-wrap items-center gap-x-[26px] gap-y-3.5 p-0 max-[48rem]:mt-3 max-[48rem]:gap-x-5 max-[48rem]:gap-y-2"
				>
					<li>
						<a href={docUrl('pq-vetkd', locale)} class={linkCls}>
							<span>{m.arch.keys}</span>
							<ArrowUpRight class="text-slate" />
						</a>
					</li>
					<li>
						<a href={docUrl('trusted-time-and-randomness-beacon', locale)} class={linkCls}>
							<span>{m.arch.time}</span>
							<ArrowUpRight class="text-slate" />
						</a>
					</li>
					<li>
						<a href={docUrl('qvsp', locale)} class={linkCls}>
							<span>{m.arch.agent}</span>
							<ArrowUpRight class="text-slate" />
						</a>
					</li>
				</ul>
			</article>

			<article>
				<p class="mb-2.5 font-mono text-[0.825rem] text-silver">{m.arch.aTag}</p>
				<h3 class="text-[1.28rem] leading-[1.35] text-bone max-[48rem]:text-[1.125rem]">
					{m.arch.a}
				</h3>
				<p class="mt-3 text-silver">{m.arch.aDesc}</p>
				<ul
					class="mt-5 flex list-none flex-wrap items-center gap-x-[26px] gap-y-3.5 p-0 max-[48rem]:mt-3 max-[48rem]:gap-x-5 max-[48rem]:gap-y-2"
				>
					<li>
						<a href={docUrl('merkle-tree-certificates', locale)} class={linkCls}>
							<span>{m.arch.mtc}</span>
							<ArrowUpRight class="text-slate" />
						</a>
					</li>
					<li>
						<a href="#roadmap" class={linkCls}>
							<span>{m.arch.aLink}</span>
							<ArrowDown class="text-slate" />
						</a>
					</li>
					<li>
						<a href="/sandbox/mtc" class={linkCls}>
							<span>{m.nav.sandbox}</span>
							<ArrowRight class="size-3.5 text-gold" />
						</a>
					</li>
					<li id="caa">
						<a href="/caa" class={linkCls}>
							<span>{m.tool.caa}</span>
							<ArrowRight class="size-3.5 text-slate" />
						</a>
					</li>
				</ul>
			</article>
		</div>

		<Disclosure summary={m.arch.diagram} class="mt-6 max-[48rem]:mt-4">
			<figure
				class="rta-scan-line mt-4 grid justify-items-center gap-4 before:mx-auto before:max-w-[490px]"
			>
				<img
					src="/assets/vault-optics-plate.png"
					alt=""
					width="960"
					height="640"
					loading="lazy"
					class="block h-auto w-[min(100%,490px)] -scale-x-100"
				/>
				<figcaption class="text-sm text-silver">{m.arch.caption}</figcaption>
			</figure>
		</Disclosure>
	</div>
</section>
