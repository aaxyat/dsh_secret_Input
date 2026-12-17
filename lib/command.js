import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { redactText, secretView } from './redact.js';

const CAPTURE_BYTES = 512 * 1024;
const OUTPUT_CHARS = 32 * 1024;
const KILL_GRACE_MS = 1500;

const SAFE_ENV_KEYS = [
  'PATH',
  'HOME',
  'USER',
  'LOGNAME',
  'SHELL',
  'TMPDIR',
  'TMP',
  'TEMP',
  'LANG',
  'LC_ALL',
  'LC_CTYPE',
  'LC_MESSAGES',
  'TZ',
  'TERM',
];

/** Start from a small allowlist instead of exposing the DSH host environment. */
export function sanitizedBaseEnv(env = process.env) {
  const result = {};
  for (const key of SAFE_ENV_KEYS) {
    if (typeof env[key] === 'string') result[key] = env[key];
  }
  for (const [key, value] of Object.entries(env)) {
    if (/^LC_[A-Z]+$/.test(key) && typeof value === 'string') result[key] = value;
  }
  return result;
}

function tailText(text, truncated) {
  const redacted = text;
  if (!truncated && redacted.length <= OUTPUT_CHARS) return { text: redacted, truncated: false };
  return { text: redacted.slice(-OUTPUT_CHARS), truncated: true };
}

/**
 * Run one command with secrets supplied through environment, temporary files,
 * or stdin. Never puts a secret in argv. Output is exact-value redacted.
 */
export function runSecureCommand({
  program,
  args = [],
  cwd,
  envEntries = [],
  fileEntries = [],
  stdinEntry = null,
  timeoutMs,
  signal,
  spawnImpl = spawn,
}) {
  return new Promise(resolve => {
    const startedAt = Date.now();
    let tempDir = null;
    let child = null;
    let settled = false;
    let timedOut = false;
    let cancelled = false;
    let spawnError = null;
    let tempCleanup = 'none';
    let timer = null;
    let graceTimer = null;
    const stdoutChunks = [];
    let stdoutBytes = 0;
    let stdoutTruncated = false;
    const stderrChunks = [];
    let stderrBytes = 0;
    let stderrTruncated = false;

    const secretViews = [
      ...envEntries.map(entry => secretView(entry.secretName, entry.buffer)),
      ...fileEntries.map(entry => secretView(entry.secretName, entry.buffer)),
      ...(stdinEntry ? [secretView(stdinEntry.secretName, stdinEntry.buffer)] : []),
    ];

    const cleanup = () => {
      if (timer !== null) clearTimeout(timer);
      if (graceTimer !== null) clearTimeout(graceTimer);
      if (signal) signal.removeEventListener('abort', onAbort);
      if (tempDir !== null) {
        try {
          fs.rmSync(tempDir, { recursive: true, force: true });
          tempCleanup = 'removed';
        } catch {
          tempCleanup = 'failed';
        }
        tempDir = null;
      }
    };

    const finish = (outcome, exitCode, exitSignal, extra = {}) => {
      if (settled) return;
      settled = true;
      cleanup();
      stdinEntry?.buffer?.fill?.(0);
      const stdoutRaw = Buffer.concat(stdoutChunks).toString('utf8');
      const stderrRaw = Buffer.concat(stderrChunks).toString('utf8');
      const out = tailText(redactText(stdoutRaw, secretViews), stdoutTruncated);
      const err = tailText(redactText(stderrRaw, secretViews), stderrTruncated);
      const result = {
        outcome,
        exitCode: typeof exitCode === 'number' ? exitCode : null,
        signal: exitSignal ?? null,
        stdout: out.text,
        stderr: err.text,
        truncated: { stdout: out.truncated, stderr: err.truncated },
        durationMs: Date.now() - startedAt,
      };
      if (extra.error) result.error = redactText(extra.error, secretViews);
      if (fileEntries.length > 0) result.tempFileCleanup = tempCleanup;
      resolve(result);
    };

    const killTree = sig => {
      if (!child || child.pid === undefined) return;
      if (process.platform === 'win32') {
        try {
          child.kill(sig);
        } catch {
          // Already gone.
        }
        return;
      }
      try {
        process.kill(-child.pid, sig);
      } catch {
        try {
          child.kill(sig);
        } catch {
          // Already gone.
        }
      }
    };

    const stop = () => {
      killTree('SIGTERM');
      if (graceTimer === null) {
        graceTimer = setTimeout(() => killTree('SIGKILL'), KILL_GRACE_MS);
        graceTimer.unref?.();
      }
    };

    const onAbort = () => {
      cancelled = true;
      stop();
    };

    try {
      if (!fs.statSync(cwd).isDirectory()) {
        finish('error', null, null, { error: 'cwd is not a directory' });
        return;
      }

      const filePaths = new Map();
      if (fileEntries.length > 0) {
        tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-secure-input-'));
        fs.chmodSync(tempDir, 0o700);
        for (const entry of fileEntries) {
          const filePath = path.join(tempDir, `${entry.envName.toLowerCase()}-${randomBytes(4).toString('hex')}.secret`);
          fs.writeFileSync(filePath, entry.buffer, { mode: 0o600, flag: 'wx' });
          filePaths.set(entry.envName, filePath);
        }
      }

      const finalArgs = args.map(arg => {
        let next = arg;
        for (const [envName, filePath] of filePaths) {
          next = next.split(`\${${envName}}`).join(filePath);
        }
        return next;
      });

      const childEnv = sanitizedBaseEnv();
      for (const entry of envEntries) childEnv[entry.envName] = entry.buffer.toString('utf8');
      for (const [envName, filePath] of filePaths) childEnv[envName] = filePath;

      try {
        child = spawnImpl(program, finalArgs, {
          cwd,
          env: childEnv,
          stdio: [stdinEntry ? 'pipe' : 'ignore', 'pipe', 'pipe'],
          detached: process.platform !== 'win32',
          windowsHide: true,
        });
      } catch (error) {
        finish('error', null, null, { error: error?.message ?? 'spawn failed' });
        return;
      }

      child.on('error', error => {
        spawnError = error?.message ?? 'spawn failed';
        finish('error', null, null, { error: spawnError });
      });

      child.stdout?.on('data', chunk => {
        const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        if (stdoutBytes >= CAPTURE_BYTES) {
          stdoutTruncated = true;
          return;
        }
        const remaining = CAPTURE_BYTES - stdoutBytes;
        if (buffer.length > remaining) {
          stdoutChunks.push(buffer.subarray(0, remaining));
          stdoutBytes += remaining;
          stdoutTruncated = true;
        } else {
          stdoutChunks.push(buffer);
          stdoutBytes += buffer.length;
        }
      });

      child.stderr?.on('data', chunk => {
        const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        if (stderrBytes >= CAPTURE_BYTES) {
          stderrTruncated = true;
          return;
        }
        const remaining = CAPTURE_BYTES - stderrBytes;
        if (buffer.length > remaining) {
          stderrChunks.push(buffer.subarray(0, remaining));
          stderrBytes += remaining;
          stderrTruncated = true;
        } else {
          stderrChunks.push(buffer);
          stderrBytes += buffer.length;
        }
      });

      child.on('close', (code, exitSignal) => {
        if (process.platform !== 'win32' && child?.pid !== undefined) {
          try {
            process.kill(-child.pid, 'SIGKILL');
          } catch {
            // No process-group members remain.
          }
        }
        const outcome = spawnError ? 'error' : timedOut ? 'timeout' : cancelled ? 'cancelled' : 'exited';
        finish(outcome, code, exitSignal, spawnError ? { error: spawnError } : {});
      });

      if (stdinEntry) {
        child.stdin?.on('error', () => {
          // The child may close stdin before consuming it.
        });
        child.stdin?.end(stdinEntry.buffer);
      }

      if (signal) {
        if (signal.aborted) {
          onAbort();
        } else {
          signal.addEventListener('abort', onAbort, { once: true });
        }
      }

      timer = setTimeout(() => {
        timedOut = true;
        stop();
      }, timeoutMs);
      timer.unref?.();
    } catch (error) {
      finish('error', null, null, { error: error?.message ?? 'command failed to start' });
    }
  });
}

export const commandLimits = { CAPTURE_BYTES, OUTPUT_CHARS };
