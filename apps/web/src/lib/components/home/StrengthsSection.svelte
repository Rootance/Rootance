<script lang="ts">
	import { Disclosure } from '$lib/components/ui'
	import { getI18n } from '$lib/i18n'
	import HandshakeRace from './HandshakeRace.svelte'

	const i18n = getI18n()
	const m = $derived(i18n.m)
</script>

<section
	id="why"
	tabindex="-1"
	aria-labelledby="why-title"
	class="border-t border-line bg-basalt-alt pt-[46px] pb-8 max-[48rem]:py-[42px]"
>
	<div class="rta-container">
		<h2 id="why-title" class="sr-only">{m.why.title}</h2>

		<div class="grid grid-cols-3 gap-[4vw] max-[48rem]:grid-cols-1 max-[48rem]:gap-[26px]">
			<article>
				<h3 class="text-[1.28rem] leading-[1.35] text-bone max-[48rem]:text-[1.125rem]">
					{m.why.pq}
				</h3>
				<p class="mt-3 text-silver">{m.why.pqDesc}</p>
			</article>
			<article>
				<h3 class="text-[1.28rem] leading-[1.35] text-bone max-[48rem]:text-[1.125rem]">
					{m.why.shared}
				</h3>
				<p class="mt-3 text-silver">{m.why.sharedDesc}</p>
			</article>
			<article>
				<h3 class="text-[1.28rem] leading-[1.35] text-bone max-[48rem]:text-[1.125rem]">
					{m.why.compact}
				</h3>
				<p class="mt-3 text-silver">{m.why.compactDesc}</p>
			</article>
		</div>

		<Disclosure summary={m.why.more} class="mt-6 max-[48rem]:mt-4">
			<p class="mb-4 max-w-[80ch] text-silver">{m.why.params}</p>
			<HandshakeRace />
		</Disclosure>
	</div>
</section>
