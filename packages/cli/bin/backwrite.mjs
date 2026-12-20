#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0

/**
 * @backwrite/cli — Thin npm wrapper for the native Backwrite OSS binary (`bw`).
 *
 * Locates the installed native `bw` binary (or offers the one-line installer
 * `curl -fsSL https://backwrite.dev/install | sh`) and forwards all arguments
 * transparently with full TTY inheritance so `bw` / `bw tui` runs natively.
 */

import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

function findBinary() {
  const isWin = process.platform === 'win32';
  const names = isWin ? ['bw.exe', 'backwrite.exe'] : ['bw', 'backwrite'];
  const candidates = [
    process.env.BACKWRITE_BIN,
    ...names.map((n) => join(homedir(), '.local', 'bin', n)),
    ...names.map((n) => join(homedir(), '.local', 'libexec', 'backwrite', n)),
    ...names.map((n) => join('/usr/local/bin', n)),
    ...names.map((n) => join('/usr/bin', n)),
  ].filter(Boolean);

  for (const p of candidates) {
    if (existsSync(p)) {
      return p;
    }
  }
  return null;
}

const bin = findBinary();
if (!bin) {
  console.error('Backwrite native binary (`bw`) not found on this machine.');
  console.error('');
  if (process.platform === 'win32') {
    console.error('Download backwrite-windows-x86_64.exe from:');
    console.error('  https://github.com/BackWrite/BackWriteOSS/releases/latest');
  } else {
    console.error('Install in one command:');
    console.error('  curl -fsSL https://backwrite.dev/install | sh');
  }
  process.exit(1);
}

const result = spawnSync(bin, process.argv.slice(2), {
  stdio: 'inherit',
  env: process.env,
});

if (result.error) {
  console.error(`Failed to launch Backwrite CLI (${bin}): ${result.error.message}`);
  process.exit(1);
}
process.exit(result.status ?? 0);
