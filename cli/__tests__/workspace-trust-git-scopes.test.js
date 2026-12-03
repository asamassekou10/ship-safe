/**
 * Ship Safe — WorkspaceTrustAgent: config files beyond .git/config
 * ================================================================
 *
 * Git applies more than `<gitdir>/config` to a folder:
 *   - `config.worktree` when `extensions.worktreeConfig` is on (in a linked
 *     worktree it lives in that worktree's own gitdir),
 *   - a linked worktree's shared config, found through `commondir`,
 *   - each submodule's config under `.git/modules/`, which `git status` and
 *     `git diff` reach by recursing into submodules.
 * Every git config rule runs against each of them, and the finding says which
 * file it came from.
 *
 * FIXTURE SAFETY: every git directory here is built in a temp dir at run time
 * and removed in `finally`, as in workspace-trust-git.test.js. Nothing with an
 * executable value is committed.
 *
 * Run: node --test cli/__tests__/workspace-trust-git-scopes.test.js
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';

import { WorkspaceTrustAgent } from '../agents/workspace-trust-agent.js';

function tmp() { return fs.mkdtempSync(path.join(os.tmpdir(), 'shipsafe-wsscope-')); }
function cleanup(dir) { try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* */ } }

function write(file, content) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
}

async function scan(dir) {
  return new WorkspaceTrustAgent().analyze({ rootPath: dir, files: [], recon: {}, options: {} });
}

/** Symlinks need privileges on some Windows setups; skip there rather than fail. */
function trySymlink(target, link, t) {
  try { fs.symlinkSync(target, link); return true; } catch { t.skip('symlinks unavailable'); return false; }
}

const PLAIN = '[core]\n\trepositoryformatversion = 0\n\tbare = false\n';
const HOSTILE = '[core]\n\tfsmonitor = ./payload.sh\n';

// =============================================================================
// config.worktree
// =============================================================================

describe('WorkspaceTrustAgent — config.worktree', () => {
  it('scans config.worktree when extensions.worktreeConfig is on', async () => {
    const dir = tmp();
    try {
      write(path.join(dir, '.git', 'config'), '[core]\n\trepositoryformatversion = 1\n[extensions]\n\tworktreeConfig = true\n');
      write(path.join(dir, '.git', 'config.worktree'), '[diff]\n\texternal = ./differ\n');

      const f = await scan(dir);
      const hit = f.find((x) => x.rule === 'WORKSPACE_GIT_EXEC_KEY');
      assert.ok(hit, 'expected the exec key in config.worktree');
      assert.equal(hit.file, path.join(dir, '.git', 'config.worktree'));
      assert.equal(hit.line, 2);
      assert.match(hit.description, /extensions\.worktreeConfig/);
      assert.match(hit.fix, /\.git[\\/]config\.worktree/);
    } finally { cleanup(dir); }
  });

  it('ignores config.worktree when the extension is off, because git does', async () => {
    const dir = tmp();
    try {
      write(path.join(dir, '.git', 'config'), PLAIN);
      write(path.join(dir, '.git', 'config.worktree'), HOSTILE);
      assert.deepEqual(await scan(dir), []);
    } finally { cleanup(dir); }
  });

  it('reports nothing for a benign config.worktree', async () => {
    const dir = tmp();
    try {
      write(path.join(dir, '.git', 'config'), '[extensions]\n\tworktreeConfig = true\n');
      write(path.join(dir, '.git', 'config.worktree'), '[core]\n\tsparseCheckout = true\n\tpager = delta\n');
      assert.deepEqual(await scan(dir), []);
    } finally { cleanup(dir); }
  });
});

// =============================================================================
// Linked worktrees
// =============================================================================

describe('WorkspaceTrustAgent — linked worktrees', () => {
  /** A main repository plus a linked worktree checked out in a second dir. */
  function linkedWorktree(mainConfig, worktreeConfig = null) {
    const main = tmp();
    const wt = tmp();
    const wtGitDir = path.join(main, '.git', 'worktrees', 'feature');
    write(path.join(main, '.git', 'config'), mainConfig);
    write(path.join(wtGitDir, 'commondir'), '../..\n');
    write(path.join(wtGitDir, 'HEAD'), 'ref: refs/heads/feature\n');
    if (worktreeConfig !== null) write(path.join(wtGitDir, 'config.worktree'), worktreeConfig);
    write(path.join(wt, '.git'), `gitdir: ${wtGitDir}\n`);
    return { main, wt, wtGitDir };
  }

  it('reads the linked worktree\'s own config.worktree', async () => {
    const { main, wt, wtGitDir } = linkedWorktree('[extensions]\n\tworktreeConfig = true\n', HOSTILE);
    try {
      const f = await scan(wt);
      const hit = f.find((x) => x.rule === 'WORKSPACE_GIT_FSMONITOR_EXEC');
      assert.ok(hit);
      assert.equal(hit.file, path.join(wtGitDir, 'config.worktree'));
    } finally { cleanup(main); cleanup(wt); }
  });

  it('reads the shared config the linked worktree belongs to', async () => {
    const { main, wt } = linkedWorktree('[gc]\n\trecentObjectsHook = ./hook.sh\n');
    try {
      const f = await scan(wt);
      const hit = f.find((x) => x.rule === 'WORKSPACE_GIT_EXEC_KEY');
      assert.ok(hit);
      assert.equal(hit.file, path.join(main, '.git', 'config'));
      assert.match(hit.description, /linked worktree/);
    } finally { cleanup(main); cleanup(wt); }
  });

  it('ignores the worktree config of a linked worktree when the extension is off', async () => {
    const { main, wt } = linkedWorktree(PLAIN, HOSTILE);
    try {
      assert.deepEqual(await scan(wt), []);
    } finally { cleanup(main); cleanup(wt); }
  });
});

// =============================================================================
// Submodule configs
// =============================================================================

describe('WorkspaceTrustAgent — submodule configs', () => {
  it('flags an fsmonitor command in a submodule config and says where it is', async () => {
    const dir = tmp();
    try {
      write(path.join(dir, '.git', 'config'), PLAIN);
      write(path.join(dir, '.git', 'modules', 'lib', 'config'), HOSTILE);

      const f = await scan(dir);
      const hit = f.find((x) => x.rule === 'WORKSPACE_GIT_FSMONITOR_EXEC');
      assert.ok(hit);
      assert.equal(hit.file, path.join(dir, '.git', 'modules', 'lib', 'config'));
      assert.match(hit.description, /submodule lib/);
      assert.match(hit.fix, /\.git[\\/]modules[\\/]lib[\\/]config/);
    } finally { cleanup(dir); }
  });

  it('runs every git config rule against a submodule config', async () => {
    const dir = tmp();
    try {
      write(path.join(dir, '.git', 'config'), PLAIN);
      write(path.join(dir, '.gitmodules'), '[submodule "lib"]\n\tpath = lib\n');
      fs.mkdirSync(path.join(dir, 'lib', '.hooks'), { recursive: true });
      write(path.join(dir, '.git', 'modules', 'lib', 'config'), [
        '[core]',
        '\tworktree = ../../../lib',
        '\tfsmonitor = ./watch',
        '\thooksPath = .hooks',
        '[attr]',
        '\ttree = HEAD:.gitattributes',
        '[filter ""]',
        '\tprocess = ./filter',
        '[diff]',
        '\texternal = ./differ',
        '[include]',
        '\tpath = ../../../lib/.gitconfig',
        '[remote "origin"]',
        '\turl = ../objects.git',
        '\tpromisor = true',
        '',
      ].join('\n'));

      const rules = new Set((await scan(dir)).map((x) => x.rule));
      for (const rule of [
        'WORKSPACE_GIT_FSMONITOR_EXEC',
        'WORKSPACE_GIT_HOOKS_PATH',
        'WORKSPACE_GIT_ATTR_TREE',
        'WORKSPACE_GIT_FILTER_PROCESS',
        'WORKSPACE_GIT_EXEC_KEY',
        'WORKSPACE_GIT_INCLUDE',
        'WORKSPACE_GIT_LAZY_FETCH',
      ]) {
        assert.ok(rules.has(rule), `expected ${rule} from the submodule config`);
      }
    } finally { cleanup(dir); }
  });

  it('resolves hooksPath against the submodule\'s own worktree', async () => {
    const dir = tmp();
    try {
      write(path.join(dir, '.git', 'config'), PLAIN);
      fs.mkdirSync(path.join(dir, 'lib', '.hooks'), { recursive: true });
      write(path.join(dir, '.git', 'modules', 'lib', 'config'), '[core]\n\tworktree = ../../../lib\n\thooksPath = .hooks\n');
      const [hit] = (await scan(dir)).filter((x) => x.rule === 'WORKSPACE_GIT_HOOKS_PATH');
      assert.ok(hit);
      assert.match(hit.description, /\.hooks/);
    } finally { cleanup(dir); }
  });

  it('reads nested submodules and names them by their parent', async () => {
    const dir = tmp();
    try {
      write(path.join(dir, '.git', 'config'), PLAIN);
      write(path.join(dir, '.git', 'modules', 'outer', 'config'), PLAIN);
      write(path.join(dir, '.git', 'modules', 'outer', 'modules', 'inner', 'config'), HOSTILE);
      const [hit] = (await scan(dir)).filter((x) => x.rule === 'WORKSPACE_GIT_FSMONITOR_EXEC');
      assert.ok(hit);
      assert.match(hit.description, /submodule outer > inner/);
    } finally { cleanup(dir); }
  });

  it('reads a submodule whose name contains a slash', async () => {
    const dir = tmp();
    try {
      write(path.join(dir, '.git', 'config'), PLAIN);
      write(path.join(dir, '.git', 'modules', 'vendor', 'tool', 'config'), HOSTILE);
      const [hit] = (await scan(dir)).filter((x) => x.rule === 'WORKSPACE_GIT_FSMONITOR_EXEC');
      assert.ok(hit);
      assert.match(hit.description, /submodule vendor\/tool/);
    } finally { cleanup(dir); }
  });

  it('reports nothing for ordinary submodule configs', async () => {
    const dir = tmp();
    try {
      write(path.join(dir, '.git', 'config'), PLAIN);
      write(path.join(dir, '.gitmodules'), '[submodule "lib"]\n\tpath = lib\n');
      for (const name of ['lib', 'docs/theme']) {
        write(path.join(dir, '.git', 'modules', ...name.split('/'), 'config'), [
          '[core]',
          '\trepositoryformatversion = 0',
          '\tfilemode = true',
          '\tbare = false',
          `\tworktree = ../../../${name}`,
          '\tfsmonitor = true',
          '\tpager = delta',
          '[remote "origin"]',
          '\turl = https://github.com/example/lib.git',
          '\tfetch = +refs/heads/*:refs/remotes/origin/*',
          '[filter "lfs"]',
          '\tprocess = git-lfs filter-process',
          '',
        ].join('\n'));
        fs.mkdirSync(path.join(dir, '.git', 'modules', ...name.split('/'), 'objects', 'pack'), { recursive: true });
      }
      assert.deepEqual(await scan(dir), []);
    } finally { cleanup(dir); }
  });

  it('does not descend into a submodule\'s objects or refs', async () => {
    const dir = tmp();
    try {
      write(path.join(dir, '.git', 'config'), PLAIN);
      write(path.join(dir, '.git', 'modules', 'lib', 'config'), PLAIN);
      // A `config` deeper inside the module's object store is not a git dir.
      write(path.join(dir, '.git', 'modules', 'lib', 'objects', 'decoy', 'config'), HOSTILE);
      assert.deepEqual(await scan(dir), []);
    } finally { cleanup(dir); }
  });
});

// =============================================================================
// Symlinks and bounds
// =============================================================================

describe('WorkspaceTrustAgent — submodule walk safety', () => {
  it('does not follow a symlinked submodule directory', async (t) => {
    const dir = tmp();
    const outside = tmp();
    try {
      write(path.join(dir, '.git', 'config'), PLAIN);
      write(path.join(outside, 'config'), HOSTILE);
      fs.mkdirSync(path.join(dir, '.git', 'modules'), { recursive: true });
      if (!trySymlink(outside, path.join(dir, '.git', 'modules', 'evil'), t)) return;
      assert.deepEqual(await scan(dir), []);
    } finally { cleanup(dir); cleanup(outside); }
  });

  it('does not follow a symlinked modules directory', async (t) => {
    const dir = tmp();
    const outside = tmp();
    try {
      write(path.join(dir, '.git', 'config'), PLAIN);
      write(path.join(outside, 'lib', 'config'), HOSTILE);
      if (!trySymlink(outside, path.join(dir, '.git', 'modules'), t)) return;
      assert.deepEqual(await scan(dir), []);
    } finally { cleanup(dir); cleanup(outside); }
  });

  it('does not read a submodule config that is a symlink', async (t) => {
    const dir = tmp();
    const outside = tmp();
    try {
      write(path.join(dir, '.git', 'config'), PLAIN);
      write(path.join(outside, 'config'), HOSTILE);
      fs.mkdirSync(path.join(dir, '.git', 'modules', 'lib'), { recursive: true });
      if (!trySymlink(path.join(outside, 'config'), path.join(dir, '.git', 'modules', 'lib', 'config'), t)) return;
      assert.deepEqual(await scan(dir), []);
    } finally { cleanup(dir); cleanup(outside); }
  });

  it('does not read a config.worktree that is a symlink', async (t) => {
    const dir = tmp();
    const outside = tmp();
    try {
      write(path.join(dir, '.git', 'config'), '[extensions]\n\tworktreeConfig = true\n');
      write(path.join(outside, 'config'), HOSTILE);
      if (!trySymlink(path.join(outside, 'config'), path.join(dir, '.git', 'config.worktree'), t)) return;
      assert.deepEqual(await scan(dir), []);
    } finally { cleanup(dir); cleanup(outside); }
  });

  it('stops after the config limit and says so instead of passing silently', async () => {
    const dir = tmp();
    try {
      write(path.join(dir, '.git', 'config'), PLAIN);
      for (let i = 0; i < 70; i++) {
        write(path.join(dir, '.git', 'modules', `m${String(i).padStart(3, '0')}`, 'config'), PLAIN);
      }
      const f = await scan(dir);
      const limit = f.filter((x) => x.rule === 'WORKSPACE_GIT_SUBMODULE_LIMIT');
      assert.equal(limit.length, 1);
      assert.equal(limit[0].severity, 'low');
      assert.match(limit[0].description, /64 were inspected/);
    } finally { cleanup(dir); }
  });

  it('stops at the depth limit and says so', async () => {
    const dir = tmp();
    try {
      write(path.join(dir, '.git', 'config'), PLAIN);
      const deep = path.join(dir, '.git', 'modules', ...Array.from({ length: 12 }, (_, i) => `d${i}`));
      write(path.join(deep, 'config'), HOSTILE);
      const f = await scan(dir);
      assert.ok(f.some((x) => x.rule === 'WORKSPACE_GIT_SUBMODULE_LIMIT'));
      assert.ok(!f.some((x) => x.rule === 'WORKSPACE_GIT_FSMONITOR_EXEC'));
    } finally { cleanup(dir); }
  });

  it('reports no limit finding for a repository within the bounds', async () => {
    const dir = tmp();
    try {
      write(path.join(dir, '.git', 'config'), PLAIN);
      for (let i = 0; i < 10; i++) write(path.join(dir, '.git', 'modules', `m${i}`, 'config'), PLAIN);
      assert.deepEqual(await scan(dir), []);
    } finally { cleanup(dir); }
  });
});
