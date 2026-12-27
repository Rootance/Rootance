<script lang="ts">
	import { getI18n } from '$lib/i18n'
	import { inView } from '$lib/motion'

	const i18n = getI18n()
	const m = $derived(i18n.m)

	const committees = $derived([
		{ label: m.safe.root, threshold: 11, total: 16 },
		{ label: m.safe.issuing, threshold: 9, total: 13 },
		{ label: m.safe.finality, threshold: 43, total: 64 }
	])
</script>

<div {@attach inView()}>
	<h3 class="mb-4 text-[1.125rem] leading-[1.35] text-bone">{m.safe.quorums}</h3>
	<dl class="m-0 grid grid-cols-3 gap-[clamp(20px,4vw,56px)] max-[48rem]:grid-cols-1">
		{#each committees as { label, threshold, total } (label)}
			<div class="border-t border-line pt-4">
				<dt class="text-[0.93rem] text-silver">{label}</dt>
				<dd class="m-0 mt-1 font-mono text-[1.5rem] leading-tight font-semibold text-bone">
					{m.safe.of(threshold, total)}
				</dd>
				<dd aria-hidden="true" class="m-0 mt-3.5 grid w-fit grid-cols-[repeat(16,9px)] gap-[4px]">
					{#each Array.from({ length: total }, (_, i) => i) as i (i)}
						<span
							style="--i: {i / total}"
							class={i < threshold
								? 'rta-quorum-cell size-[9px] rounded-[1px] bg-gold'
								: 'size-[9px] rounded-[1px] border border-line-strong'}
						></span>
					{/each}
				</dd>
			</div>
		{/each}
	</dl>
</div>
