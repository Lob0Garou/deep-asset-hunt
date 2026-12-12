import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

function repo(t) {
  const cwd = mkdtempSync(join(tmpdir(), 'publication-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const env = { ...process.env };
  for (const key of Object.keys(env)) if (key.startsWith('GIT_')) delete env[key];
  Object.assign(env, { GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : '/dev/null' });
  function run(bin, args, status = 0) {
    const result = spawnSync(bin, args, { cwd, env, encoding: 'utf8' });
    assert.equal(result.status, status, result.error?.message || result.stderr);
    return result.stderr;
  }
  const git = (...args) => run('git', args);
  const check = (status = 0) => run(process.execPath, ['tools/check-staged.mjs'], status);
  const install = (status = 0) => run(process.execPath, ['tools/check-staged.mjs', '--install'], status);
  function put(path, value = 'synthetic\n') {
    mkdirSync(dirname(join(cwd, path)), { recursive: true });
    writeFileSync(join(cwd, path), value);
  }
  git('init', '-q');
  git('config', 'user.name', 'Local Test');
  git('config', 'user.email', 'local@example.invalid');
  mkdirSync(join(cwd, 'tools'));
  copyFileSync(new URL('../.gitignore', import.meta.url), join(cwd, '.gitignore'));
  copyFileSync(new URL('check-staged.mjs', import.meta.url), join(cwd, 'tools/check-staged.mjs'));
  return { git, check, put, run, install };
}

test('hook allows safe files, blocks forced additions and preserves existing hooks', t => {
  const { git, put, install, run } = repo(t);
  install();
  assert.match(install(1), /EEXIST/);
  put('public docs/[draft].md');
  git('add', '.');
  git('commit', '-qm', 'public');
  put('engine/data/private.json');
  git('add', '-f', 'engine/data/private.json');
  const msg = run('git', ['commit', '-qm', 'private'], 1);
  assert.match(msg, /Ignored files staged/);
  assert.ok(!msg.includes('engine/data/private.json'));
});

test('index takes precedence over unstaged edits, including literal path characters', t => {
  const { git, put, check } = repo(t);
  const file = 'docs/[draft] café.md';
  const dummy = 'cae_' + 'z'.repeat(24);
  put(file, dummy);
  git('add', '--', file);
  put(file, 'safe');
  const msg = check(1);
  assert.match(msg, /Possible credential/);
  assert.ok(!msg.includes(dummy));
  git('add', '--', file);
  put(file, dummy);
  check();
});

test('renames into ignored paths fail and deleting a previously tracked private file succeeds', t => {
  const { git, put, check } = repo(t);
  put('source.txt');
  git('add', 'source.txt');
  git('commit', '-qm', 'base');
  git('mv', 'source.txt', '.env.local');
  assert.match(check(1), /Ignored files staged/);
  git('commit', '-qm', 'simulate historical file');
  git('rm', '--cached', '.env.local');
  check();
});

test('repository-specific private paths are excluded while the public file stays visible', t => {
  const { git, put, check, run } = repo(t);
  for (const path of ['data/file', 'engine/data/file', 'logs/cases/a', 'notes/reviews/a', 'inbox/a', 'db.sqlite-journal', 'local.sqlite-wal', 'copy.http', 'test.har', 'wire.pcapng', '.env']) {
    put(path);
    git('check-ignore', '-q', '--', path);
  }
  put('engine/routes.json');
  run('git', ['check-ignore', '-q', '--', 'engine/routes.json'], 1);
  git('add', 'engine/routes.json');
  check();
});
