/**
 * The agent-config fixtures hold planted attacks. Under their real names an
 * agent working in this repository could load them, so they are stored as
 * `AGENTS.md.fixture` and put in place in a temp folder.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function agentConfigFixtures() {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ship-safe-agent-config-')));
  fs.cpSync(path.resolve('cli/__tests__/fixtures/agent-config'), root, { recursive: true });
  for (const file of fs.readdirSync(root, { recursive: true })) {
    if (file.endsWith('.fixture')) fs.renameSync(path.join(root, file), path.join(root, file.slice(0, -'.fixture'.length)));
  }
  process.once('exit', () => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
