import { describe, expect, it } from 'vitest';
import { applyOutletMessage } from './outlet-sync';

describe('applyOutletMessage', () => {
	it('applies content changes without originalContent', () => {
		const updated = applyOutletMessage({ id: 'a', content: 'key sk-1' }, { content: '[REDACTED]' });
		expect(updated).toEqual({ id: 'a', content: '[REDACTED]' });
	});

	it('applies output-only changes', () => {
		const output = [{ type: 'function_call_output', output: '[screenshot discarded]' }];
		expect(applyOutletMessage({ content: 'x', output: [] }, { content: 'x', output })?.output).toBe(
			output
		);
	});

	it('returns null when nothing changed', () => {
		expect(
			applyOutletMessage({ content: 'x', output: [1] }, { content: 'x', output: [1] })
		).toBeNull();
	});
});
