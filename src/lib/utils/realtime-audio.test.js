import { beforeAll, describe, expect, it, vi } from 'vitest';

let Processor;

beforeAll(async () => {
	globalThis.AudioWorkletProcessor = class {
		constructor() {
			this.port = { postMessage: vi.fn(), onmessage: null };
		}
	};
	globalThis.registerProcessor = (_, cls) => (Processor = cls);
	await import('./realtime-audio.js');
});

const make = () => new Processor();
const send = (p, data) => p.port.onmessage({ data });
const audio = (p, n, response_id = 'r1') =>
	send(p, {
		type: 'audio',
		samples: new Float32Array(n).fill(1),
		response_id,
		item_id: 'i',
		content_index: 0
	});
const run = (p) => {
	const out = new Float32Array(128);
	p.process([[]], [[out]]);
	return out;
};

describe('realtime audio processor', () => {
	it('counts an underrun mid-reply and fades out to 0', () => {
		const p = make();
		audio(p, 1920);
		let out;
		for (let i = 0; i < 14; i++) out = run(p);
		expect(p.underruns).toBe(0);
		out = run(p); // 1920 = 15 * 128: the 15th block drains the queue
		expect(p.underruns).toBe(1);
		expect(out[127]).toBe(0);
		expect(out[127 - 47]).toBeGreaterThan(0.9);
	});

	it('does not count a drained finished response', () => {
		const p = make();
		audio(p, 1920);
		send(p, { type: 'done', response_id: 'r1' });
		for (let i = 0; i < 20; i++) run(p);
		expect(p.underruns).toBe(0);
	});

	it('needs 4800 samples after an underrun and fades in from 0', () => {
		const p = make();
		audio(p, 1920);
		for (let i = 0; i < 15; i++) run(p);
		expect(p.underruns).toBe(1);
		audio(p, 1920);
		expect(run(p).every((s) => s === 0)).toBe(true);
		audio(p, 2880);
		const out = run(p);
		expect(out[0]).toBe(0);
		expect(out[47]).toBeGreaterThan(0.9);
		expect(p.rebuffer).toBe(false);
	});

	it('fades out within 48 samples on pause without an underrun, then fades in', () => {
		const p = make();
		audio(p, 4800);
		run(p);
		send(p, { type: 'pause', paused: true });
		const out = run(p);
		expect(out[0]).toBeGreaterThan(0.9);
		expect(out[47]).toBe(0);
		expect(out.subarray(48).every((s) => s === 0)).toBe(true);
		expect(p.underruns).toBe(0);
		expect(run(p).every((s) => s === 0)).toBe(true);
		send(p, { type: 'pause', paused: false });
		const resumed = run(p);
		expect(resumed[0]).toBe(0);
		expect(resumed[47]).toBeGreaterThan(0.9);
	});
});
