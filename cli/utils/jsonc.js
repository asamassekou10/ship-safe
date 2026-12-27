/**
 * Parse JSON the way editors and coding agents do: comments and trailing
 * commas allowed, a leading byte-order mark ignored.
 *
 * Strings are copied verbatim, so `"https://x"` and `"a /* b"` survive.
 * Stripping comments with a regex instead lets a file that an editor accepts
 * fail to parse here, which hides whatever it configures.
 *
 * Throws SyntaxError on anything else that is not JSON.
 */
export function parseJsonc(text) {
  const source = text.replace(/^\uFEFF/, '');
  const out = [];
  let comma = -1; // index in `out` of a comma that may turn out to be trailing

  for (let i = 0; i < source.length; i++) {
    const c = source[i];
    if (c === '"') {
      let end = i + 1;
      while (end < source.length && source[end] !== '"') end += source[end] === '\\' ? 2 : 1;
      out.push(source.slice(i, end + 1));
      i = end;
      comma = -1;
    } else if (c === '/' && source[i + 1] === '/') {
      while (i + 1 < source.length && source[i + 1] !== '\n' && source[i + 1] !== '\r') i++;
    } else if (c === '/' && source[i + 1] === '*') {
      const end = source.indexOf('*/', i + 2);
      i = end === -1 ? source.length : end + 1;
      out.push(' ');
    } else {
      if ((c === '}' || c === ']') && comma !== -1) out[comma] = ' ';
      if (c === ',') comma = out.length;
      else if (!/\s/.test(c)) comma = -1;
      out.push(c);
    }
  }
  return JSON.parse(out.join(''));
}
