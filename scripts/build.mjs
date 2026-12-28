import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(pkgRoot, '..', '..');
const distDir = path.join(pkgRoot, 'dist');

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

function runTsc(tscCli, tsconfigName) {
  return new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      [tscCli, '-p', path.join(pkgRoot, tsconfigName)],
      {
        cwd: pkgRoot,
        stdio: 'inherit'
      }
    );
    child.on('error', reject);
    child.on('exit', (code) => {
      if (code === 0) {
        resolve();
      } else {
        reject(new Error(`tsc -p ${tsconfigName} exited with code ${code}`));
      }
    });
  });
}

function assertCleanStandaloneOutput() {
  for (const sub of ['esm', 'cjs']) {
    const testLeak = path.join(distDir, sub, '__tests__');
    if (fs.existsSync(testLeak)) {
      throw new Error(`Unexpected test artifact leaked into dist/${sub}/__tests__`);
    }
    const entries = fs.readdirSync(path.join(distDir, sub));
    for (const file of entries) {
      if (!file.endsWith('.d.ts')) continue;
      const content = fs.readFileSync(path.join(distDir, sub, file), 'utf8');
      if (content.includes('@aegis/shared')) {
        throw new Error(
          `Published declaration dist/${sub}/${file} must remain standalone without @aegis/shared imports`
        );
      }
    }
  }
}

export async function buildSdk() {
  const tscCli = resolveTscCli();

  // Permanently clean old single-target & dist/__tests__ artifacts
  fs.rmSync(distDir, { recursive: true, force: true });

  await Promise.all([
    runTsc(tscCli, 'tsconfig.esm.json'),
    runTsc(tscCli, 'tsconfig.cjs.json')
  ]);

  fs.writeFileSync(
    path.join(distDir, 'cjs', 'package.json'),
    `${JSON.stringify({ type: 'commonjs' }, null, 2)}\n`,
    'utf8'
  );

  assertCleanStandaloneOutput();
}

const isDirectRun =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  buildSdk().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
