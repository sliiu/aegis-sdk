import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildSdk } from './build.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(pkgRoot, '..', '..');
const srcDir = path.join(pkgRoot, 'src');
const distEsmIndex = path.join(pkgRoot, 'dist', 'esm', 'index.js');
const distCjsIndex = path.join(pkgRoot, 'dist', 'cjs', 'index.js');
const distCjsPkg = path.join(pkgRoot, 'dist', 'cjs', 'package.json');
const testOutDir = path.join(pkgRoot, '.test-dist');

function resolveTscCli() {
  const candidates = [
    path.join(pkgRoot, 'node_modules', 'typescript', 'bin', 'tsc'),
    path.join(repoRoot, 'node_modules', 'typescript', 'bin', 'tsc')
  ];
  for (const cand of candidates) {
    if (fs.existsSync(cand)) {
      return cand;
    }
  }
  throw new Error('Unable to locate typescript/bin/tsc in workspace node_modules');
}

function getLatestNonTestSrcMtimeMs() {
  let latest = 0;
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    if (entry.isDirectory() && entry.name === '__tests__') continue;
    const full = path.join(srcDir, entry.name);
    const stat = fs.statSync(full);
    if (stat.mtimeMs > latest) {
      latest = stat.mtimeMs;
    }
  }
  const pkgJsonMtime = fs.statSync(path.join(pkgRoot, 'package.json')).mtimeMs;
  return Math.max(latest, pkgJsonMtime);
}

function isDistFresh() {
  if (
    !fs.existsSync(distEsmIndex) ||
    !fs.existsSync(distCjsIndex) ||
    !fs.existsSync(distCjsPkg)
  ) {
    return false;
  }
  if (fs.existsSync(path.join(pkgRoot, 'dist', '__tests__'))) {
    return false;
  }
  const minDistMtime = Math.min(
    fs.statSync(distEsmIndex).mtimeMs,
    fs.statSync(distCjsIndex).mtimeMs
  );
  return minDistMtime >= getLatestNonTestSrcMtimeMs();
}

function runNodeProcess(args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, {
      cwd: pkgRoot,
      stdio: 'inherit'
    });
    child.on('error', reject);
    child.on('exit', (code) => {
      if (code === 0) {
        resolve();
      } else {
        reject(new Error(`Command node ${args.join(' ')} exited with code ${code}`));
      }
    });
  });
}

async function main() {
  if (!isDistFresh()) {
    await buildSdk();
  }

  const tscCli = resolveTscCli();
  fs.rmSync(testOutDir, { recursive: true, force: true });
  try {
    await runNodeProcess([tscCli, '-p', path.join(pkgRoot, 'tsconfig.test.json')]);
    await runNodeProcess([path.join(testOutDir, '__tests__', 'sdk.test.js')]);
  } finally {
    fs.rmSync(testOutDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
