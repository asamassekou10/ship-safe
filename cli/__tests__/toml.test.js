import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { parseToml } from '../utils/toml.js';

/** Tables have no prototype, so compare them as plain data. */
const plain = (text) => JSON.parse(JSON.stringify(parseToml(text)));

describe('parseToml', () => {
  it('reads tables, arrays of tables, dotted and quoted keys', () => {
    assert.deepEqual(plain('\uFEFFa.b = 1 # c\r\n"x.y" = \'C:\\d\'\r\n[t.u]\nk = true\n[[l]]\nn = 1\n[l.m]\no = 2\n[[l]]\nn = 3\n[t]\nz = 0x1F'), {
      a: { b: 1 }, 'x.y': 'C:\\d', t: { u: { k: true }, z: 31 }, l: [{ n: 1, m: { o: 2 } }, { n: 3 }],
    });
  });

  it('reads strings the way they are written', () => {
    assert.deepEqual(plain(String.raw`a = "q\" # \u0041\\"
b = '''
it's ''two'''''
c = '# not a comment'`), { a: 'q" # A\\', b: "it's ''two''", c: '# not a comment' });
    assert.equal(parseToml('s = """\none \\\n   two\n"""').s, 'one two\n');
  });

  it('reads arrays and inline tables across lines', () => {
    assert.deepEqual(plain('a = [ # x\n 1, [2.5, "]"],\n]\nb = { c.d = 1, e = [{ f = 2 }], }\nw = 2026-12-28T10:00:00Z'),
      { a: [1, [2.5, ']']], b: { c: { d: 1 }, e: [{ f: 2 }] }, w: '2026-12-28T10:00:00Z' });
  });

  it('treats __proto__ as an ordinary key', () => {
    const table = parseToml('[__proto__]\npolluted = 1');
    assert.equal({}.polluted, undefined);
    assert.equal(table.__proto__.polluted, 1);
  });

  it('rejects what is not TOML instead of guessing', () => {
    for (const text of ['a', 'a =', 'a = b', 'a = 1 b = 2', 'a = "x', '[a', '[a]\n[a]', 'a = 1\na = 2', 'a = [1 2]', 'a = [,]',
      'a = { b = 1 }\n[a.c]', 'a = [1]\n[[a]]', 'a.b = 1\n[a]', '[[a]]\n[a]', 'a = "\\q"', 'a = "\\ud800"', 'a = 01', '= 1', '{"a": 1}']) {
      assert.throws(() => parseToml(text), SyntaxError, text);
    }
  });
});
