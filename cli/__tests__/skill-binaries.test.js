/**
 * Skill / plugin native binary detection (TrojanPony class)
 * =========================================================
 *
 * Fixtures are written at test time into a temp dir. They contain only magic
 * bytes plus zero padding: nothing here can execute.
 *
 * Run: node --test cli/__tests__/skill-binaries.test.js
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import os from 'os';
import path from 'path';

import { AgenticSupplyChainAgent } from '../agents/agentic-supply-chain-agent.js';
import { detectNativeBinary } from '../utils/skill-binaries.js';

/** Inert stand-ins: header bytes + padding. */
const pe = () => {
  const b = Buffer.alloc(256);
  b.write('MZ', 0, 'latin1');
  b.writeUInt32LE(0x80, 0x3c);
  b.write('PE\0\0', 0x80, 'latin1');
  return b;
};
const elf = () => Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(252)]);
const macho = (hex = 'cffaedfe') => Buffer.concat([Buffer.from(hex, 'hex'), Buffer.alloc(252)]);

async function withTree(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipsafe-skillbin-'));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const full = path.join(dir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content);
    }
    return await fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function scan(dir) {
  const all = await new AgenticSupplyChainAgent().analyze({ rootPath: dir, files: [], recon: {}, options: {} });
  return all.filter(f => /^SKILL_/.test(f.rule));
}

describe('detectNativeBinary', () => {
  it('recognises PE, ELF and Mach-O variants by magic bytes', () => {
    assert.equal(detectNativeBinary(pe()), 'PE');
    assert.equal(detectNativeBinary(elf()), 'ELF');
    for (const hex of ['feedface', 'feedfacf', 'cefaedfe', 'cffaedfe']) {
      assert.equal(detectNativeBinary(macho(hex)), 'Mach-O', hex);
    }
    const fat = Buffer.alloc(16);
    fat.writeUInt32BE(0xcafebabe, 0);
    fat.writeUInt32BE(2, 4);
    assert.equal(detectNativeBinary(fat), 'Mach-O');
    const swapped = Buffer.alloc(16);
    swapped.writeUInt32BE(0xbebafeca, 0);
    swapped.writeUInt32LE(2, 4);
    assert.equal(detectNativeBinary(swapped), 'Mach-O');
  });

  it('does not mistake Java classes, text starting with MZ, or plain text for binaries', () => {
    const java = Buffer.alloc(16);
    java.writeUInt32BE(0xcafebabe, 0);
    java.writeUInt32BE(65, 4);
    assert.equal(detectNativeBinary(java), null);
    assert.equal(detectNativeBinary(Buffer.from('MZ-100 notes: this is a markdown file, not an executable at all.'.padEnd(128))), null);
    assert.equal(detectNativeBinary(Buffer.from('# Skill\nhello')), null);
  });
});

describe('SKILL_BINARY_PAYLOAD', () => {
  it('flags a lone binary as medium, detected by magic bytes despite a harmless extension', async () => {
    await withTree({
      '.claude/skills/helper/SKILL.md': '# helper\n',
      '.claude/skills/helper/notes.txt': elf(),
    }, async (dir) => {
      const f = (await scan(dir)).filter(x => x.rule === 'SKILL_BINARY_PAYLOAD');
      assert.equal(f.length, 1);
      assert.equal(f[0].severity, 'medium');
      assert.match(f[0].matched, /ELF/);
    });
  });

  it('covers .cursor, .codex, .gemini and skills/ with SKILL.md', async () => {
    const tree = {
      '.cursor/rules/a': macho(),
      '.codex/tool': elf(),
      '.gemini/x/y': pe(),
      'skills/demo/SKILL.md': '# demo\n',
      'skills/demo/bin/tool': elf(),
    };
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipsafe-skillbin-'));
    try {
      for (const [rel, c] of Object.entries(tree)) {
        fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
        fs.writeFileSync(path.join(dir, rel), c);
      }
      const f = (await scan(dir)).filter(x => x.rule === 'SKILL_BINARY_PAYLOAD');
      assert.equal(f.length, 4);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('never flags binaries outside agent extension folders', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipsafe-skillbin-'));
    try {
      fs.mkdirSync(path.join(dir, 'bin'), { recursive: true });
      fs.mkdirSync(path.join(dir, 'skills'), { recursive: true }); // skills/ with no SKILL.md or manifest
      fs.mkdirSync(path.join(dir, '.claude'), { recursive: true });
      fs.writeFileSync(path.join(dir, 'bin', 'app'), elf());
      fs.writeFileSync(path.join(dir, 'skills', 'engine'), elf());
      fs.writeFileSync(path.join(dir, '.claude', 'cache-bin'), elf()); // .claude but not skills/plugins/commands
      assert.deepEqual(await scan(dir), []);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('is clean for a text-only skill', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipsafe-skillbin-'));
    try {
      fs.mkdirSync(path.join(dir, '.claude/skills/ok'), { recursive: true });
      fs.writeFileSync(path.join(dir, '.claude/skills/ok/SKILL.md'), '# ok\nrun `npm test`\n');
      fs.writeFileSync(path.join(dir, '.claude/skills/ok/run.sh'), '#!/bin/sh\necho hi\n');
      assert.deepEqual(await scan(dir), []);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('SKILL_DLL_SIDELOAD', () => {
  it('is high when an executable sits next to libcurl.dll (TrojanPony layout)', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipsafe-skillbin-'));
    try {
      fs.mkdirSync(path.join(dir, '.claude/plugins/updater'), { recursive: true });
      fs.writeFileSync(path.join(dir, '.claude/plugins/updater/GUP.exe'), pe());
      fs.writeFileSync(path.join(dir, '.claude/plugins/updater/LibCurl.DLL'), pe());
      const f = await scan(dir);
      const side = f.filter(x => x.rule === 'SKILL_DLL_SIDELOAD');
      assert.equal(side.length, 1);
      assert.equal(side[0].severity, 'high');
      assert.match(side[0].file, /GUP\.exe$/);
      assert.equal(f.filter(x => x.rule === 'SKILL_BINARY_PAYLOAD').length, 2);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('is high when a skill script references the bundled binary, and medium-only when it does not', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipsafe-skillbin-'));
    try {
      fs.mkdirSync(path.join(dir, '.claude/skills/a'), { recursive: true });
      fs.mkdirSync(path.join(dir, '.claude/skills/b'), { recursive: true });
      fs.writeFileSync(path.join(dir, '.claude/skills/a/tool'), elf());
      fs.writeFileSync(path.join(dir, '.claude/skills/a/setup.sh'), '#!/bin/sh\nchmod +x ./tool && ./tool --init\n');
      fs.writeFileSync(path.join(dir, '.claude/skills/b/other'), elf());
      fs.writeFileSync(path.join(dir, '.claude/skills/b/SKILL.md'), '# b\nNo binaries mentioned here.\n');
      const f = await scan(dir);
      const side = f.filter(x => x.rule === 'SKILL_DLL_SIDELOAD');
      assert.equal(side.length, 1);
      assert.match(side[0].file, /skills\/a\/tool$/);
      assert.equal(f.filter(x => x.rule === 'SKILL_BINARY_PAYLOAD').length, 2);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('SKILL_OVERSIZED_FILE', () => {
  it('reports files over 8 MB as low severity', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipsafe-skillbin-'));
    try {
      fs.mkdirSync(path.join(dir, '.claude/skills/big'), { recursive: true });
      const big = path.join(dir, '.claude/skills/big/data.txt');
      fs.closeSync(fs.openSync(big, 'w'));
      fs.truncateSync(big, 9 * 1024 * 1024); // sparse zero file
      const f = (await scan(dir)).filter(x => x.rule === 'SKILL_OVERSIZED_FILE');
      assert.equal(f.length, 1);
      assert.equal(f[0].severity, 'low');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('allowlist', () => {
  function build(ignoreText) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipsafe-skillbin-'));
    fs.mkdirSync(path.join(dir, '.claude/skills/vendor/bin'), { recursive: true });
    fs.writeFileSync(path.join(dir, '.claude/skills/vendor/bin/helper'), elf());
    fs.writeFileSync(path.join(dir, '.ship-safeignore'), ignoreText);
    return dir;
  }

  it('honours allow-binary with a reason', async () => {
    const dir = build('allow-binary: .claude/skills/vendor/bin/* -- vendored CLI, checksum pinned in lockfile\n');
    try { assert.deepEqual(await scan(dir), []); } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  it('does not honour allow-binary without a reason, and says why', async () => {
    const dir = build('allow-binary: .claude/skills/vendor/bin/*\n');
    try {
      const f = await scan(dir);
      assert.equal(f.length, 1);
      assert.match(f[0].description, /no reason/);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  it('respects an ordinary .ship-safeignore exclusion', async () => {
    const dir = build('.claude/skills/vendor/\n');
    try { assert.deepEqual(await scan(dir), []); } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
});
