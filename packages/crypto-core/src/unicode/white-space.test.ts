import { describe, expect, it } from 'vitest';

import { isWhiteSpace16 } from './nfkc16';
import { removeWhiteSpace, trimWhiteSpace } from './white-space';

describe('White_Space helpers', () => {
  it('remove exactly the characters of the pinned White_Space property', () => {
    // Every code point of the Basic Multilingual Plane and one of each
    // supplementary plane: the property has no member outside the BMP.
    const outside: number[] = [];
    for (let cp = 0; cp <= 0xffff; cp++) {
      if (cp >= 0xd800 && cp <= 0xdfff) continue;
      const kept = removeWhiteSpace(`a${String.fromCodePoint(cp)}b`).length === 3;
      if (kept === isWhiteSpace16(cp)) outside.push(cp);
    }
    for (let plane = 1; plane <= 16; plane++) {
      expect(isWhiteSpace16(plane * 0x10000)).toBe(false);
    }
    expect(outside).toEqual([]);
  });

  it('keep a byte order mark, which is not white space', () => {
    expect(removeWhiteSpace('\ufeffab')).toBe('\ufeffab');
    expect(trimWhiteSpace('\ufeff ab \ufeff')).toBe('\ufeff ab \ufeff');
  });

  it('trim both ends and nothing in between', () => {
    expect(trimWhiteSpace('\u00a0\t a\u3000b \u0085\n')).toBe('a\u3000b');
    expect(removeWhiteSpace('\u00a0\t a\u3000b \u0085\n')).toBe('ab');
    expect(trimWhiteSpace(' \u2003\n')).toBe('');
    expect(trimWhiteSpace('')).toBe('');
  });

  it('trim in time that grows with the length of the text, not with its square', () => {
    // Quadratic work on this text takes about twenty seconds, past the limit of a test.
    const text = `a${' '.repeat(200_000)}b`;
    expect(trimWhiteSpace(text) === text).toBe(true);
  });
});
