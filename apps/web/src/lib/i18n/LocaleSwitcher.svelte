<script lang="ts">
	import DropdownMenu from '$lib/components/ui/DropdownMenu.svelte'
	import ToggleGroup from '$lib/components/ui/ToggleGroup.svelte'
	import ChevronDown from '$lib/components/ui/icons/ChevronDown.svelte'
	import Languages from '$lib/components/ui/icons/Languages.svelte'
	import { getMotion } from '$lib/motion'
	import { cn } from '$lib/utils'
	import { localeFullNames, localeNames, locales, type Locale } from './locales'
	import { getI18n } from './state.svelte'

	let {
		variant = 'inline',
		class: className
	}: {
		variant?: 'inline' | 'dropdown'
		class?: string
	} = $props()

	const i18n = getI18n()
	const motion = getMotion()

	const inlineItems = locales.map((code) => ({
		value: code,
		label: localeNames[code],
		lang: code === 'zh' ? 'zh-CN' : 'en'
	}))

	const dropdownItems = locales.map((code) => ({
		value: code,
		label: localeFullNames[code]
	}))

	function onSelect(code: Locale) {
		i18n.set(code, { animate: motion.enabled })
	}
</script>

{#if variant === 'dropdown'}
	<DropdownMenu
		items={dropdownItems}
		value={i18n.locale}
		{onSelect}
		title={i18n.m.a11y.lang}
		align="end"
		sideOffset={8}
		class={className}
	>
		{#snippet trigger()}
			<span class="sr-only">{i18n.m.a11y.lang}</span>
			<Languages />
			<span class="text-[0.83rem] font-medium">{localeNames[i18n.locale]}</span>
			<ChevronDown class="opacity-65 group-data-[state=open]:rotate-180" />
		{/snippet}
	</DropdownMenu>
{:else}
	<ToggleGroup
		items={inlineItems}
		value={i18n.locale}
		onValueChange={onSelect}
		ariaLabel={i18n.m.a11y.lang}
		variant="ghost"
		class={cn('gap-1', className)}
	/>
{/if}
