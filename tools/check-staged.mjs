// Local publication check. Never import the engine or print staged contents.
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';

function git(args, input) {
  const result = spawnSync('git', args, { input, maxBuffer: 16 * 1024 * 1024 });
  const expectedMiss = ['check-ignore', 'grep', 'config'].includes(args[0]);
  if (result.error || !(result.status === 0 || (expectedMiss && result.status === 1))) {
    throw new Error('Git check failed (' + args[0] + '). Check the repository and index.');
  }
  return result;
}

function install() {
  if (git(['config', '--get', 'core.hooksPath']).status === 0) {
    throw new Error('Custom hooks path detected. Add node tools/check-staged.mjs to your existing hook.');
  }
  const hook = git(['rev-parse', '--git-path', 'hooks/pre-commit']).stdout.toString().trimEnd();
  try {
    writeFileSync(hook, '#!/bin/sh\nexec node tools/check-staged.mjs\n', { flag: 'wx', mode: 0o755 });
  } catch (error) {
    throw new Error('Hook was not installed (' + error.code + '). Check existing hooks and permissions.');
  }
  console.log('Installed local pre-commit check.');
}

const secret = [
  '-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY-----',
  'cae_[a-zA-Z0-9_-]{16,}',
  String.raw`MAGPIE_API_KEY["']?[[:space:]]*[:=][[:space:]]*["'][^"'[:space:]<>]{8,}["']`,
].join('|');

function check() {
  // A rename into a private directory counts as an addition. Deletions are always safe to stage.
  const names = git(['diff', '--cached', '--name-only', '--no-renames', '--diff-filter=ACMT', '-z']).stdout;
  if (!names.length) return;
  if (git(['check-ignore', '--no-index', '--stdin', '-z'], names).status === 0) {
    throw new Error('Ignored files staged. Review git diff --cached --name-only and unstage private files.');
  }
  // Keep command lines below Windows limits. Use literal paths and read only index blobs.
  let batch = [], size = 0;
  function scan() {
    if (git(['grep', '--cached', '-q', '-I', '-E', '-e', secret, '--', ...batch]).status === 0) {
      throw new Error('Possible credential in staged text. Unstage it and remove the literal before committing.');
    }
    batch = [];
    size = 0;
  }
  for (const name of names.toString('utf8').split('\0').slice(0, -1)) {
    const path = ':(literal)' + name;
    if (size + path.length > 12000 && batch.length) scan();
    batch.push(path);
    size += path.length + 3;
  }
  if (batch.length) scan();
}

try {
  if (git(['rev-parse', '--show-prefix']).stdout.toString().trim()) {
    throw new Error('Run from the repository root.');
  }
  if (process.argv.length === 2) check();
  else if (process.argv.length === 3 && process.argv[2] === '--install') install();
  else throw new Error('Usage: node tools/check-staged.mjs [--install]');
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
