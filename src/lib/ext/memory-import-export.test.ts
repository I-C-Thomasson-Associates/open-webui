import { describe, expect, it } from 'vitest';
import {
	buildAddOperations,
	buildMemoryExportPayloadV2,
	normalizeImportPayload
} from './memory-import-export';

describe('memory export/import folder scope', () => {
	it('round-trips folder_id and keeps legacy entries account-wide', () => {
		const exported = buildMemoryExportPayloadV2([
			{ content: 'scoped', type: 'user', folder_id: 'folder-1' },
			{ content: 'global', type: 'user' }
		]);
		expect(exported.memories.map((m) => m.folder_id)).toEqual(['folder-1', null]);

		const { records } = normalizeImportPayload(exported);
		const ops = buildAddOperations(records);
		expect(ops.map((op) => op.folder_id)).toEqual(['folder-1', undefined]);
		expect(buildAddOperations(normalizeImportPayload(['legacy string']).records)[0].folder_id).toBe(
			undefined
		);
	});
});
