<script lang="ts">
	import { page } from '$app/state'
	import { getI18n, LocaleSwitcher } from '$lib/i18n'
	import { MotionToggle } from '$lib/motion'
	import { cn } from '$lib/utils'
	import { Dialog } from 'bits-ui'
	import { onMount } from 'svelte'
	import BrandMark from './BrandMark.svelte'

	interface Props {
		isHome?: boolean
	}

	let { isHome = false }: Props = $props()

	const i18n = getI18n()
	const m = $derived(i18n.m)

	const HOME_SECTIONS = ['why', 'scenarios', 'quickstart', 'security', 'roadmap'] as const
	type HomeSectionId = (typeof HOME_SECTIONS)[number]

	const navItems = $derived(
		HOME_SECTIONS.map((id) => ({
			id,
			href: isHome ? `#${id}` : `/#${id}`,
			label: m.nav[id],
			emphasized: id === 'quickstart'
		}))
	)

	const isCaaPage = $derived(page.url.pathname.startsWith('/caa'))
	const isSandboxPage = $derived(page.url.pathname.startsWith('/sandbox'))

	let activeSection = $state<HomeSectionId | null>(null)
	let mobileOpen = $state(false)

	onMount(() => {
		if (!isHome) return

		let scheduled = false
		const markSection = () => {
			scheduled = false
			const sections = HOME_SECTIONS.map((id) => document.getElementById(id))
			const visibleIdx = sections.findIndex((section) => {
				if (!section) return false
				const rect = section.getBoundingClientRect()
				return rect.top <= 96 && rect.bottom > 96
			})
			const atEnd = window.scrollY + window.innerHeight >= document.documentElement.scrollHeight - 1
			if (atEnd) {
				activeSection = 'roadmap'
			} else if (visibleIdx >= 0) {
				activeSection = HOME_SECTIONS[visibleIdx]
			} else {
				activeSection = null
			}
		}

		const schedule = () => {
			if (!scheduled) {
				scheduled = true
				requestAnimationFrame(markSection)
			}
		}

		const resizeObserver = new ResizeObserver(schedule)
		resizeObserver.observe(document.body)
		window.addEventListener('scroll', schedule, { passive: true })
		document.addEventListener('scrollend', schedule, { passive: true })
		schedule()

		return () => {
			resizeObserver.disconnect()
			window.removeEventListener('scroll', schedule)
			document.removeEventListener('scrollend', schedule)
		}
	})
</script>

<a
	href="#main-content"
	class="sr-only fixed top-3 left-4 z-50 rounded-[var(--radius-rta)] bg-gold px-3.5 py-2 font-mono text-sm font-semibold text-basalt focus:not-sr-only"
>
	{m.a11y.skip}
</a>

<header
	class={cn(
		'rta-site-header sticky top-0 z-30 h-[var(--nav-h)] border-b border-line bg-basalt',
		isHome && 'rta-home-header'
	)}
>
	<div class="rta-container flex h-full items-center gap-4">
		<BrandMark
			href={isHome ? '#top' : '/'}
			ariaLabel={m.a11y.home}
			hideWordmarkOnTiny
			class="mr-auto"
		/>

		<nav aria-label={m.a11y.primaryNav} class="flex items-center">
			<!-- Desktop inline navigation -->
			<div class="hidden items-center gap-[clamp(24px,3vw,48px)] min-[62rem]:flex">
				<ul
					class={cn(
						'm-0 flex list-none items-center gap-[clamp(18px,2.2vw,36px)] p-0',
						isHome && 'rta-scrollspy-nav'
					)}
				>
					{#each navItems as item (item.id)}
						<li>
							<a
								href={item.href}
								aria-current={isHome && activeSection === item.id ? 'location' : undefined}
								class={cn(
									'inline-flex min-h-10 items-center text-[0.9rem] font-medium no-underline transition-colors hover:text-bone hover:no-underline',
									item.emphasized ? 'text-bone' : 'text-silver'
								)}
							>
								{item.label}
							</a>
						</li>
					{/each}
					<li>
						<a
							href="/sandbox/mtc"
							aria-current={isSandboxPage ? 'page' : undefined}
							class={cn(
								'inline-flex min-h-10 items-center text-[0.9rem] font-medium no-underline transition-colors hover:text-bone hover:no-underline',
								isSandboxPage ? 'text-gold underline underline-offset-[7px]' : 'text-gold/90'
							)}
						>
							{m.nav.sandbox}
						</a>
					</li>
					{#if !isHome}
						<li>
							<a
								href="/caa"
								aria-current={isCaaPage ? 'page' : undefined}
								class={cn(
									'inline-flex min-h-10 items-center text-[0.9rem] font-medium no-underline transition-colors hover:text-bone hover:no-underline',
									isCaaPage ? 'text-bone underline underline-offset-[7px]' : 'text-silver'
								)}
							>
								{m.nav.caa}
							</a>
						</li>
					{/if}
				</ul>
				<LocaleSwitcher />
			</div>

			<!-- Mobile navigation drawer via bits-ui Dialog -->
			<div class="flex items-center min-[62rem]:hidden">
				<Dialog.Root bind:open={mobileOpen}>
					<Dialog.Trigger
						class="inline-flex min-h-10 items-center text-[0.9rem] font-medium text-silver transition-colors hover:text-bone"
					>
						{mobileOpen ? m.nav.close : m.nav.menu}
					</Dialog.Trigger>
					<Dialog.Portal>
						<Dialog.Overlay
							class="fixed inset-0 top-[var(--nav-h)] z-40 bg-basalt-deep/65 data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=open]:animate-in data-[state=open]:fade-in-0"
						/>
						<Dialog.Content
							aria-label={m.a11y.mobileNav}
							class={cn(
								'fixed top-[var(--nav-h)] right-0 z-50 max-h-[calc(100dvh-var(--nav-h))] w-[min(100%,360px)] overflow-auto border border-line bg-titanium px-6 py-3.5 text-bone shadow-[0_18px_48px_-12px_rgba(0,0,0,0.75)]',
								'data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=closed]:slide-out-to-right-4 data-[state=open]:animate-in data-[state=open]:fade-in-0 data-[state=open]:slide-in-from-right-4'
							)}
						>
							<Dialog.Title class="sr-only">{m.a11y.primaryNav}</Dialog.Title>
							<ul class="m-0 flex list-none flex-col items-stretch p-0">
								{#each navItems as item (item.id)}
									<li>
										<a
											href={item.href}
											aria-current={isHome && activeSection === item.id ? 'location' : undefined}
											onclick={() => (mobileOpen = false)}
											class={cn(
												'inline-flex min-h-11 w-full items-center text-[0.9rem] font-medium no-underline transition-colors hover:text-bone hover:no-underline',
												isHome && activeSection === item.id
													? 'text-bone underline underline-offset-[7px]'
													: item.emphasized
														? 'text-bone'
														: 'text-silver'
											)}
										>
											{item.label}
										</a>
									</li>
								{/each}
								<li>
									<a
										href="/sandbox/mtc"
										aria-current={isSandboxPage ? 'page' : undefined}
										onclick={() => (mobileOpen = false)}
										class={cn(
											'inline-flex min-h-11 w-full items-center text-[0.9rem] font-medium no-underline transition-colors hover:text-bone hover:no-underline',
											isSandboxPage ? 'text-gold underline underline-offset-[7px]' : 'text-gold/90'
										)}
									>
										{m.nav.sandbox}
									</a>
								</li>
								{#if !isHome}
									<li>
										<a
											href="/caa"
											aria-current={isCaaPage ? 'page' : undefined}
											onclick={() => (mobileOpen = false)}
											class={cn(
												'inline-flex min-h-11 w-full items-center text-[0.9rem] font-medium no-underline transition-colors hover:text-bone hover:no-underline',
												isCaaPage ? 'text-bone underline underline-offset-[7px]' : 'text-silver'
											)}
										>
											{m.nav.caa}
										</a>
									</li>
								{/if}
							</ul>
							<div class="mt-2 border-t border-line pt-2">
								<LocaleSwitcher />
							</div>
						</Dialog.Content>
					</Dialog.Portal>
				</Dialog.Root>
			</div>
		</nav>

		<MotionToggle />
	</div>
</header>
