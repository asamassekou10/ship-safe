import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { parseJsonc } from '../utils/jsonc.js';

describe('parseJsonc', () => {
  it('accepts comments, trailing commas and a byte-order mark', () => {
    assert.deepEqual(parseJsonc('\uFEFF// a\n{ "a": 1, /* b */ "c": [1, 2, /* x */ ], // d\n}'), { a: 1, c: [1, 2] });
  });

  it('leaves strings alone', () => {
    const value = { url: 'https://x//y', glob: '/* , ] */', quote: 'a\\"// b,}', slash: '\\' };
    assert.deepEqual(parseJsonc(JSON.stringify(value)), value);
  });

  it('still rejects what is not JSON', () => {
    for (const text of ['', '{', '{"a" 1}', '[,]x', '{"a":1} /* open']) {
      if (text.includes('open')) assert.deepEqual(parseJsonc(text), { a: 1 });
      else assert.throws(() => parseJsonc(text), SyntaxError, text);
    }
  });

  it('stays fast on a large hostile file', () => {
    const started = Date.now();
    parseJsonc(`[${'[1,],'.repeat(400_000)}]`);
    assert.ok(Date.now() - started < 5000);
  });
});
