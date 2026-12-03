import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

for (const folder of ['lib', 'bin', 'test', 'examples']) {
  for (const path of readdirSync(folder, { recursive: true })) {
    if (!path.endsWith('.mjs')) continue;
    const checked = spawnSync(process.execPath, ['--check', join(folder, path)], { stdio: 'inherit' });
    if (checked.error) throw checked.error;
    if (checked.status !== 0) process.exit(checked.status ?? 1);
  }
}
