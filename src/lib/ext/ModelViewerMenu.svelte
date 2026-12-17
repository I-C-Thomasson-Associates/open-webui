<script lang="ts">
	import { getContext } from 'svelte';
	import DropdownSub from '$lib/components/common/DropdownSub.svelte';
	import ChevronRight from '$lib/components/icons/ChevronRight.svelte';
	import Icon from '$lib/components/chat/FileNav/Icon.svelte';
	import { recentModelViewers, type ModelViewerRef } from './modelViewer';

	export let onOpen: (ref: ModelViewerRef) => void;
	const i18n: any = getContext('i18n');
</script>

{#if $recentModelViewers.length}
	<DropdownSub contentClass="select-none z-50" maxWidth={320} sideOffset={6}>
		<button
			slot="trigger"
			type="button"
			class="flex h-[1.6875rem] w-full cursor-pointer select-none items-center gap-2 rounded-xl px-2 text-start text-[0.8125rem] outline-hidden"
		>
			<Icon name="cube" size={14} />
			<span class="min-w-0 flex-1 truncate text-start">{$i18n.t('Model viewer')}</span>
			<ChevronRight className="size-3.5 shrink-0 text-base-400 rtl:rotate-180" />
		</button>
		{#each $recentModelViewers as ref (ref.serverId + ref.versionIds.join('|'))}
			<button on:click={() => onOpen(ref)}>
				<span class="flex-1 truncate text-start">{ref.name}</span>
			</button>
		{/each}
	</DropdownSub>
{/if}
