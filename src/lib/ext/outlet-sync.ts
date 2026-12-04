// Fork change 33: sync outlet filter changes into the open chat.
// Also applies output-only changes (Tool Screenshot Cleanup) and never keeps
// originalContent, so a later full-chat save can't write a redacted secret back.
import equal from 'fast-deep-equal';

type OutletMessage = { content?: string; output?: unknown; [key: string]: unknown };

/** Updated message to store, or null when the outlet changed nothing. */
export function applyOutletMessage<T extends OutletMessage>(
	existing: T,
	msg: OutletMessage
): T | null {
	const changed =
		existing.content !== msg.content || (msg.output && !equal(existing.output, msg.output));
	return changed ? { ...existing, ...msg } : null;
}
