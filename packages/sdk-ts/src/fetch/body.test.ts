import { describe, expect, it } from 'vitest';

import { collectBody } from './body';

async function* pieces(count: number, piece: (index: number) => Uint8Array) {
  for (let i = 0; i < count; i++) yield piece(i);
}

describe('collectBody', () => {
  it('keeps what a piece held when the transport fills the same buffer again', async () => {
    const buffer = new Uint8Array(1);
    const whole = await collectBody(
      pieces(3, (index) => {
        buffer[0] = 65 + index;
        return buffer;
      }),
    );
    expect(new TextDecoder().decode(whole)).toBe('ABC');
  });

  it('puts pieces of every size together in order, empty ones included', async () => {
    const sizes = [0, 1, 70_000, 0, 9_000_000, 3, 65_536];
    const expected = new Uint8Array(sizes.reduce((sum, size) => sum + size, 0));
    for (let i = 0; i < expected.length; i++) expected[i] = (i * 31 + (i >> 8)) & 0xff;
    let offset = 0;
    const whole = await collectBody(
      pieces(sizes.length, (index) => {
        const piece = expected.subarray(offset, offset + sizes[index]!);
        offset += sizes[index]!;
        return piece;
      }),
    );
    expect(Buffer.compare(whole, expected)).toBe(0);
  });

  it('of nothing is nothing', async () => {
    expect((await collectBody(pieces(0, () => new Uint8Array(0)))).byteLength).toBe(0);
  });
});
