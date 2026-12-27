<script lang="ts">
	import { docUrl, GITHUB_REPO_URL } from '$lib/brand'
	import { CopyButton } from '$lib/components/ui'
	import ArrowUpRight from '$lib/components/ui/icons/ArrowUpRight.svelte'
	import { getI18n } from '$lib/i18n'
	import { cn } from '$lib/utils'
	import { Accordion } from 'bits-ui'

	const i18n = getI18n()
	const m = $derived(i18n.m)
	const locale = $derived(i18n.locale)

	let openSteps = $state<string[]>(['build'])

	const steps = $derived([
		{
			id: 'build',
			index: '01',
			title: m.qs.build,
			note: null,
			optional: false,
			code: `git clone https://github.com/Rootance/rootance.git
cd rootance
CARGO_BUILD_JOBS=2 cargo build --locked --profile ci -p rta-core -p rta-cli --bins`
		},
		{
			id: 'node',
			index: '02',
			title: m.qs.node,
			note: m.qs.keep,
			optional: false,
			code: `./target/ci/rta-core --serve --dev-single-host-direct-sign --dev --bind 127.0.0.1:18880`
		},
		{
			id: 'cli',
			index: '03',
			title: m.qs.cli,
			note: m.qs.keys,
			optional: false,
			code: `demo=$(mktemp -d)
curl -fsS http://127.0.0.1:18880/chain/status -o "$demo/devnet.json"
./target/ci/rta-cli keygen --alg mldsa65 --out "$demo/key.json"
./target/ci/rta-cli beacon tsa --key "$demo/key.json" --file README.md > "$demo/token.json"`
		},
		{
			id: 'proof',
			index: '04',
			title: m.qs.proof,
			note: m.qs.valid,
			optional: false,
			code: `./target/ci/rta-cli verify timestamp-token --file README.md \\
  --token "$demo/token.json" --trusted-pk "$demo/devnet.json"`
		},
		{
			id: 'extra',
			index: null,
			title: m.qs.other,
			note: m.qs.checkHelp,
			optional: true,
			code: `CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo check --workspace --all-targets
python3 -B scripts/accept_threshold_light.py`
		}
	])

	const linkCls =
		'inline-flex items-center gap-1.5 py-[5px] text-[0.93rem] font-[550] text-bone no-underline hover:underline hover:underline-offset-4'
</script>

<section
	id="quickstart"
	tabindex="-1"
	aria-labelledby="quickstart-title"
	class="border-t border-line bg-basalt-alt py-[clamp(52px,5.7vw,90px)] max-[48rem]:py-[42px]"
>
	<div
		class="rta-container grid grid-cols-[minmax(0,0.8fr)_minmax(0,1.4fr)] gap-[clamp(32px,6vw,90px)] max-[62rem]:grid-cols-1"
	>
		<div>
			<h2
				id="quickstart-title"
				class="mb-5 text-[clamp(1.8rem,3vw,2.4rem)] leading-[1.22] text-bone"
			>
				{m.qs.title}
			</h2>
			<p class="text-silver">{m.qs.lead}</p>
			<ul
				class="mt-5 flex list-none flex-wrap items-center gap-x-[26px] gap-y-3.5 p-0 max-[48rem]:mt-3"
			>
				<li>
					<a href={docUrl('user-guide', locale)} class={linkCls}>
						<span>{m.foot.guide}</span>
						<ArrowUpRight class="text-slate" />
					</a>
				</li>
				<li>
					<a href={GITHUB_REPO_URL} class={linkCls}>
						<span>GitHub</span>
						<ArrowUpRight class="text-slate" />
					</a>
				</li>
			</ul>
		</div>

		<Accordion.Root type="multiple" bind:value={openSteps} class="min-w-0">
			{#each steps as step (step.id)}
				<Accordion.Item
					value={step.id}
					class="min-w-0 border-t border-line-strong last:border-b data-[state=open]:pb-[1.1rem]"
				>
					<Accordion.Header level={3}>
						<Accordion.Trigger
							id="step-{step.id}"
							class={cn(
								'group flex min-h-[46px] w-full items-center gap-3 py-4 text-left transition-colors',
								step.optional
									? 'text-[0.9rem] font-[450] text-silver hover:text-bone data-[state=open]:text-bone'
									: 'font-[550] text-bone'
							)}
						>
							<span
								aria-hidden="true"
								class="ml-0.5 inline-block size-[0.42em] flex-none -rotate-45 border-r-[1.5px] border-b-[1.5px] border-current transition-transform duration-150 group-data-[state=open]:-translate-y-0.5 group-data-[state=open]:rotate-45"
							></span>
							{#if step.index}
								<span
									class="font-mono text-[0.825rem] text-silver group-data-[state=open]:text-gold"
								>
									{step.index}
								</span>
							{/if}
							<span>{step.title}</span>
						</Accordion.Trigger>
					</Accordion.Header>

					<Accordion.Content hiddenUntilFound class="min-w-0">
						{#if step.note}
							<p class="mb-4 max-w-[80ch] text-silver">{step.note}</p>
						{/if}
						<div
							class="rta-scan-line max-w-full min-w-0 rounded-[var(--radius-rta)] border border-line bg-basalt-deep px-[18px] py-3.5 max-[40rem]:p-3"
						>
							<div
								class="mb-3.5 flex items-center justify-between gap-3 border-b border-line pb-2.5 font-mono text-[0.8125rem] text-slate"
							>
								<span>Shell</span>
								<CopyButton text={step.code} srContext={step.title} />
							</div>
							<!-- Horizontally scrollable code region stays keyboard-focusable (WCAG 2.1.1). -->
							<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
							<pre
								tabindex="0"
								role="region"
								aria-labelledby="step-{step.id}"
								class="m-0 max-w-full rta-scrollbar overflow-x-auto pb-1.5 font-mono text-[0.84rem] leading-[1.7] whitespace-pre [tab-size:2] text-bone"><code
									class="font-mono">{step.code}</code
								></pre>
						</div>
					</Accordion.Content>
				</Accordion.Item>
			{/each}
		</Accordion.Root>
	</div>
</section>
