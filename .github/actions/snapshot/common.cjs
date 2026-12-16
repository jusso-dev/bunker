'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

function isNested(parent, child) {
  const rel = path.relative(parent, child);
  return rel === '' || (!rel.startsWith(`..${path.sep}`) && rel !== '..' && !path.isAbsolute(rel));
}

function isExecutableFile(candidate) {
  try {
    const stat = fs.statSync(candidate);
    if (!stat.isFile()) return false;
    if (process.platform !== 'win32') {
      fs.accessSync(candidate, fs.constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

function resolveBinary(binary, repo, work, env) {
  if (binary !== 'bunker' && !path.isAbsolute(binary)) {
    throw new Error('binary must be bunker or an absolute path');
  }
  let resolved = binary;
  if (binary === 'bunker') {
    const pathEnv = env.PATH || '';
    if (!pathEnv) return binary;
    const dirs = pathEnv.split(path.delimiter).filter(Boolean);
    const exts = process.platform === 'win32'
      ? (env.PATHEXT || '.EXE;.CMD;.BAT').split(';').filter(Boolean)
      : [''];
    let found = null;
    for (const dir of dirs) {
      for (const ext of exts) {
        const candidate = path.join(dir, `${binary}${ext}`);
        if (isExecutableFile(candidate)) {
          found = fs.realpathSync(candidate);
          break;
        }
      }
      if (found) break;
    }
    if (!found) {
      throw new Error('bunker executable not found on PATH');
    }
    resolved = found;
  } else if (fs.existsSync(binary)) {
    resolved = fs.realpathSync(binary);
  }
  if (path.isAbsolute(resolved) && (isNested(work, resolved) || isNested(repo, resolved))) {
    throw new Error('binary must reside outside the workspace and repository');
  }
  return resolved;
}

function validatePostState(state) {
  if (!state || typeof state !== 'object') {
    throw new Error('invalid saved state');
  }
  const { repo, work, binary } = state;
  if (
    typeof repo !== 'string' || !path.isAbsolute(repo) ||
    typeof work !== 'string' || !path.isAbsolute(work) ||
    typeof binary !== 'string' || !path.isAbsolute(binary)
  ) {
    throw new Error('saved state must contain absolute repo, work, and binary paths');
  }
  const realRepo = fs.realpathSync(repo);
  const realWork = fs.realpathSync(work);
  const realBinary = fs.realpathSync(binary);
  if (realRepo !== repo || realWork !== work || realBinary !== binary) {
    throw new Error('saved paths changed before post snapshot');
  }
  if (isNested(realWork, realRepo) || isNested(realRepo, realWork)) {
    throw new Error('repository must be outside the workspace; neither may contain the other');
  }
  if (!fs.statSync(realRepo).isDirectory() || !fs.statSync(realWork).isDirectory()) {
    throw new Error('repository and workspace must be directories');
  }
  if (!isExecutableFile(realBinary)) {
    throw new Error('saved binary is not an executable file');
  }
  if (isNested(realWork, realBinary) || isNested(realRepo, realBinary)) {
    throw new Error('binary must reside outside the workspace and repository');
  }
  return { repo: realRepo, work: realWork, binary: realBinary };
}

function paths(env) {
  const repository = env.INPUT_REPOSITORY;
  const workspace = env.INPUT_WORKSPACE || env.GITHUB_WORKSPACE;
  if (!repository || !path.isAbsolute(repository) || !workspace) {
    throw new Error('repository must be absolute and workspace must be set');
  }
  const repo = fs.realpathSync(repository);
  const work = fs.realpathSync(workspace);
  if (isNested(work, repo) || isNested(repo, work)) {
    throw new Error('repository must be outside the workspace; neither may contain the other');
  }
  if (!fs.statSync(repo).isDirectory() || !fs.statSync(work).isDirectory()) {
    throw new Error('repository and workspace must be directories');
  }
  if (!env.BUNKER_PASSPHRASE) throw new Error('BUNKER_PASSPHRASE must be supplied through job-level env');
  const binary = resolveBinary(env.INPUT_BINARY || 'bunker', repo, work, env);
  return { repo, work, binary };
}

function run(binary, args) {
  // Never echo argv, child output or environment: repository errors may expose paths.
  const child = spawnSync(binary, args, { stdio: 'ignore', shell: false });
  if (child.error || child.status !== 0) throw new Error('Bunker command failed; run the same operation locally for diagnosis');
}
module.exports = { paths, run, validatePostState };
