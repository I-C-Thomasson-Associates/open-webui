import { describe, expect, it } from 'vitest';
import {
	buildAddOperations,
	buildMemoryExportPayloadV2,
	normalizeImportPayload
} from './memory-import-export';

describe('memory export/import folder_id', () => {
	it('still imports old exports with folder_id, drops it from ops, and never exports it', () => {
		const old = {
			version: 2,
			memories: [{ content: 'scoped', type: 'user', folder_id: 'folder-1' }]
		};
		const { records } = normalizeImportPayload(old);
		expect(records).toHaveLength(1);
		const ops = buildAddOperations(records);
		expect(ops).toHaveLength(1);
		expect(ops[0]).not.toHaveProperty('folder_id');
		expect(buildAddOperations(normalizeImportPayload(['legacy string']).records)).toHaveLength(1);

		const exported = buildMemoryExportPayloadV2([{ content: 'x', type: 'user' }]);
		expect(exported.memories[0]).not.toHaveProperty('folder_id');
	});
});
