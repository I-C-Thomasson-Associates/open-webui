<script context="module" lang="ts">
	export type RealtimeEngine = 'openai' | 'azure' | 'openrouter' | 'azure_live';

	export type RealtimeSettings = {
		ENABLED?: boolean;
		ENGINE?: string;
		PROVIDER?: RealtimeEngine;
		AUTH_TYPE?: 'api_key' | 'microsoft_entra_id';
		OPENAI_API_BASE_URL: string;
		OPENAI_API_KEY: string;
		MODEL: string;
		VOICE: string;
		TRANSCRIPTION_MODEL: string;
		REALTIME_CALL_PROMPT_TEMPLATE: string;
		[key: string]: unknown;
	};

	// Examples only: these are not enforced and do not claim availability. Azure has no
	// default base URL (it is resource specific); the placeholder is shown instead.
	export const REALTIME_PRESETS: Record<
		RealtimeEngine,
		{ base: string; model: string; voice: string; transcription: string }
	> = {
		openai: {
			base: 'https://api.openai.com/v1',
			model: 'gpt-realtime-2.1-mini',
			voice: 'marin',
			transcription: 'gpt-transcribe'
		},
		azure: { base: '', model: 'gpt-realtime', voice: 'alloy', transcription: 'whisper-1' },
		openrouter: {
			base: 'https://openrouter.ai/api/v1',
			model: 'openai/gpt-4o-audio-preview',
			voice: 'alloy',
			transcription: 'google/gemini-2.5-flash'
		},
		// GPT-Live transcribes speech itself, so no transcription model is needed.
		azure_live: { base: '', model: 'gpt-live-1', voice: 'marin', transcription: '' }
	};

	export const normalizeEngine = (engine: unknown): RealtimeEngine =>
		engine === 'azure' || engine === 'openrouter' || engine === 'azure_live' ? engine : 'openai';

	export const providerFor = (settings: { PROVIDER?: unknown; ENGINE?: unknown }): RealtimeEngine =>
		normalizeEngine(settings.PROVIDER !== undefined ? settings.PROVIDER : settings.ENGINE);

	// Called only for an explicit user selection. Always clears the API key so a key for
	// one provider is never sent to another; other fields take the selected defaults.
	export const applyEngine = (settings: RealtimeSettings, engine: unknown): RealtimeSettings => {
		const key = normalizeEngine(engine);
		const preset = REALTIME_PRESETS[key];
		const { ENGINE: _legacy, ...current } = settings;
		return {
			...current,
			PROVIDER: key,
			AUTH_TYPE: 'api_key',
			OPENAI_API_BASE_URL: preset.base,
			OPENAI_API_KEY: '',
			MODEL: preset.model,
			VOICE: preset.voice,
			TRANSCRIPTION_MODEL: preset.transcription
		};
	};
</script>

<script lang="ts">
	import { getContext } from 'svelte';
	import type { Writable } from 'svelte/store';
	import type { i18n as i18nType } from 'i18next';

	import SensitiveInput from '$lib/components/common/SensitiveInput.svelte';
	import SettingsSelect from '$lib/components/common/SettingsSelect.svelte';
	import Textarea from '$lib/components/common/Textarea.svelte';
	import AdminSettingField from '$lib/components/admin/Settings/AdminSettingField.svelte';

	const i18n = getContext<Writable<i18nType>>('i18n');

	export let realtime: RealtimeSettings;
	export let inputClass = '';
	export let textareaClass = '';

	// Display only; the stored value is not touched on render.
	$: engine = providerFor(realtime);
	$: preset = REALTIME_PRESETS[engine];

	$: selected = engine;

	const onEngineChange = () => {
		realtime = applyEngine(realtime, selected);
	};

	$: baseLabel =
		engine === 'azure' || engine === 'azure_live'
			? $i18n.t('Azure OpenAI base URL')
			: engine === 'openrouter'
				? $i18n.t('OpenRouter base URL')
				: $i18n.t('OpenAI API Base URL');
	$: modelLabel =
		engine === 'azure' || engine === 'azure_live'
			? $i18n.t('Azure model deployment')
			: engine === 'openrouter'
				? $i18n.t('Audio output model')
				: $i18n.t('Voice Model');
	$: transcriptionLabel =
		engine === 'openrouter'
			? $i18n.t('Input audio chat model')
			: $i18n.t('Input Transcription Model');
</script>

<AdminSettingField label={$i18n.t('Realtime provider')} forId="realtime-provider">
	<SettingsSelect
		id="realtime-provider"
		bind:value={selected}
		ariaLabel={$i18n.t('Realtime provider')}
		on:change={onEngineChange}
	>
		<option value="openai">{$i18n.t('OpenAI Realtime')}</option>
		<option value="azure">{$i18n.t('Azure OpenAI Realtime')}</option>
		<option value="openrouter">{$i18n.t('OpenRouter (turn-based)')}</option>
		<option value="azure_live">{$i18n.t('GPT-Live (Azure AI Foundry)')}</option>
	</SettingsSelect>
</AdminSettingField>

{#if engine === 'azure'}
	<p class="text-[0.6875rem] text-gray-400 dark:text-gray-600">
		{$i18n.t('settings.audio.realtime.azureUrlHelp')}
	</p>
{:else if engine === 'azure_live'}
	<p class="text-[0.6875rem] text-gray-400 dark:text-gray-600">
		{$i18n.t(
			'GPT-Live listens and speaks at the same time and decides when to reply; requests still go to the selected chat model. Use the Foundry resource base URL ending in /openai/v1 and the GPT-Live deployment name. API key only; no avatar gestures. Long answers are summarised aloud and shown in chat.'
		)}
	</p>
{:else if engine === 'openrouter'}
	<p class="text-[0.6875rem] text-gray-400 dark:text-gray-600">
		{$i18n.t(
			'Turn-based, not native realtime: speech-to-text, then the selected chat model, then spoken audio. Latency is higher because the full response is buffered and must be WAV (24 kHz mono PCM16) for playback; it is not a native stream. There are no avatar gestures and no exact native barge-in. Voice calls still use authenticated chat delegation, and tool approval is unchanged. Example models are not enforced and do not imply availability.'
		)}
	</p>
{/if}

{#if engine === 'azure'}
	<AdminSettingField
		label={$i18n.t('Authentication')}
		description={realtime.AUTH_TYPE === 'microsoft_entra_id' ? $i18n.t('settings.audio.realtime.entraHelp') : ''}
		forId="realtime-auth-type"
	>
		<SettingsSelect id="realtime-auth-type" bind:value={realtime.AUTH_TYPE} ariaLabel={$i18n.t('Authentication')}>
			<option value="api_key">{$i18n.t('API Key')}</option>
			<option value="microsoft_entra_id">{$i18n.t('settings.audio.realtime.entra')}</option>
		</SettingsSelect>
	</AdminSettingField>
{/if}

<div class="grid grid-cols-1 gap-2" class:sm:grid-cols-2={realtime.AUTH_TYPE !== 'microsoft_entra_id'}>
	<AdminSettingField label={baseLabel} forId="realtime-base-url">
		<input
			id="realtime-base-url"
			class={inputClass}
			bind:value={realtime.OPENAI_API_BASE_URL}
			placeholder={engine === 'azure'
				? 'https://resource.openai.azure.com/openai/v1'
				: engine === 'azure_live'
					? 'https://resource.cognitiveservices.azure.com/openai/v1'
					: preset.base}
		/>
	</AdminSettingField>
	{#if realtime.AUTH_TYPE !== 'microsoft_entra_id'}
	<AdminSettingField label={$i18n.t('API Key')}>
		<SensitiveInput
			variant="settings"
			placeholder={$i18n.t('API Key')}
			bind:value={realtime.OPENAI_API_KEY}
			required
		/>
	</AdminSettingField>
	{/if}
</div>
<div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
	<AdminSettingField label={modelLabel} description={engine === 'azure' ? $i18n.t('settings.audio.realtime.deploymentHelp') : ''} forId="realtime-model">
		<input
			id="realtime-model"
			class={inputClass}
			bind:value={realtime.MODEL}
			placeholder={preset.model}
		/>
	</AdminSettingField>
	<AdminSettingField label={$i18n.t('Voice')} forId="realtime-voice">
		<input
			id="realtime-voice"
			class={inputClass}
			bind:value={realtime.VOICE}
			placeholder={preset.voice}
		/>
	</AdminSettingField>
</div>
{#if engine !== 'azure_live'}
	<AdminSettingField label={transcriptionLabel} forId="realtime-transcription-model">
		<input
			id="realtime-transcription-model"
			class={inputClass}
			bind:value={realtime.TRANSCRIPTION_MODEL}
			placeholder={preset.transcription}
		/>
	</AdminSettingField>
{/if}
<AdminSettingField
	label={$i18n.t('Prompt Template')}
	description={engine === 'openrouter'
		? $i18n.t(
				'OpenRouter ignores the Realtime prompt template because every request uses the selected chat model.'
			)
		: ''}
	forId="realtime-prompt-template"
>
	<Textarea
		id="realtime-prompt-template"
		className={textareaClass}
		bind:value={realtime.REALTIME_CALL_PROMPT_TEMPLATE}
		maxSize={300}
		placeholder={$i18n.t('Leave empty to use the default prompt, or enter a custom prompt')}
	/>
</AdminSettingField>
