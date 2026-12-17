import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import { normalizeOrigins, parseTargetUrl } from './origins.js';
import { redactText, secretView } from './redact.js';
import { runSecureCommand } from './command.js';

export const LEASE_MS = 10 * 60 * 1000;
export const PENDING_MS = 10 * 60 * 1000;
export const MAX_SECRET_CHARS = 32768;
export const MAX_SECRET_BYTES = 128 * 1024;
export const MAX_OUTPUT_CHARS = 32 * 1024;
export const MAX_RESPONSE_BYTES = 256 * 1024;

const NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const ENV_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const SECRET_KINDS = new Set(['api_key', 'password', 'private_key', 'text']);
const HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);
const FORBIDDEN_REQUEST_HEADERS = new Set([
  'host',
  'content-length',
  'transfer-encoding',
  'connection',
  'cookie',
  'set-cookie',
  'proxy-authorization',
  'upgrade',
  'te',
  'trailer',
  'keep-alive',
]);
const RESERVED_ENV = new Set(['PATH', 'HOME', 'SHELL', 'NODE_OPTIONS', 'DYLD_INSERT_LIBRARIES', 'LD_PRELOAD']);

export class BrokerError extends Error {
  constructor(message, statusCode = 400, code = 'invalid') {
    super(message);
    this.name = 'BrokerError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function requireText(value, field, { min = 1, max = 200, trim = true } = {}) {
  if (typeof value !== 'string') throw new BrokerError(`${field} must be a string`);
  const text = trim ? value.trim() : value;
  if (text.length < min) throw new BrokerError(`${field} is required`);
  if (text.length > max) throw new BrokerError(`${field} is too long (max ${max} characters)`);
  if (text.includes('\0')) throw new BrokerError(`${field} contains a NUL character`);
  return text;
}

function validateName(value) {
  if (typeof value !== 'string' || !NAME_RE.test(value)) {
    throw new BrokerError('name must start with a letter or underscore and contain only letters, digits and underscores (max 64 characters)');
  }
  return value;
}

function validateEnvName(value, field) {
  if (typeof value !== 'string' || !ENV_RE.test(value)) {
    throw new BrokerError(`${field} must be a valid environment-variable name`);
  }
  return value;
}

function asStringArray(value, field, maxItems, maxItemLength) {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw new BrokerError(`${field} must be an array of strings`);
  if (value.length > maxItems) throw new BrokerError(`${field} has too many items (max ${maxItems})`);
  return value.map(item => {
    if (typeof item !== 'string') throw new BrokerError(`${field} must contain only strings`);
    if (item.length > maxItemLength) throw new BrokerError(`${field} contains an item that is too long`);
    if (item.includes('\0')) throw new BrokerError(`${field} contains a NUL character`);
    return item;
  });
}

function iso(ms) {
  return new Date(ms).toISOString();
}

export class SecureInputBroker {
  constructor({
    now = Date.now,
    setTimer = setTimeout,
    clearTimer = clearTimeout,
    leaseMs = LEASE_MS,
    pendingMs = PENDING_MS,
    fetchImpl = globalThis.fetch,
    runCommand = runSecureCommand,
    randomId = () => randomBytes(24).toString('hex'),
    maxSecretChars = MAX_SECRET_CHARS,
    maxSecretBytes = MAX_SECRET_BYTES,
  } = {}) {
    this._now = now;
    this._setTimer = setTimer;
    this._clearTimer = clearTimer;
    this._leaseMs = leaseMs;
    this._pendingMs = pendingMs;
    this._fetch = fetchImpl;
    this._runCommand = runCommand;
    this._randomId = randomId;
    this._maxSecretChars = maxSecretChars;
    this._maxSecretBytes = maxSecretBytes;
    this._leases = new Map();
    this._pending = new Map();
    this._disposed = false;
  }

  _assertLive() {
    if (this._disposed) throw new BrokerError('Secure input is shutting down', 503, 'disposed');
  }

  _key(sessionId, name) {
    return `${sessionId}\u0000${name}`;
  }

  _arm(timer) {
    timer?.unref?.();
    return timer;
  }

  _sessionViews(sessionId) {
    const views = [];
    for (const lease of this._leases.values()) {
      if (lease.sessionId === sessionId) views.push(secretView(lease.name, lease.buffer));
    }
    return views;
  }

  _releaseLease(key) {
    const lease = this._leases.get(key);
    if (!lease) return;
    this._leases.delete(key);
    this._clearTimer(lease.timer);
    lease.buffer.fill(0);
  }

  _expireLease(key) {
    const lease = this._leases.get(key);
    if (!lease) return;
    if (this._now() >= lease.expiresAt) {
      this._releaseLease(key);
    } else {
      lease.timer = this._arm(this._setTimer(() => this._expireLease(key), lease.expiresAt - this._now()));
    }
  }

  _activeLease(sessionId, name) {
    const key = this._key(sessionId, name);
    const lease = this._leases.get(key);
    if (!lease) return null;
    if (this._now() >= lease.expiresAt) {
      this._releaseLease(key);
      return null;
    }
    return lease;
  }

  _lease(sessionId, name) {
    const key = this._key(sessionId, name);
    const lease = this._leases.get(key);
    if (!lease) {
      throw new BrokerError(`No remembered secret named "${name}" in this session.`, 404, 'secret_not_found');
    }
    if (this._now() >= lease.expiresAt) {
      this._releaseLease(key);
      throw new BrokerError(`The remembered secret "${name}" has expired. Ask the user again.`, 410, 'secret_expired');
    }
    return lease;
  }

  _storeLease({ sessionId, name, secretKind, label, reason, allowedOrigins, buffer }) {
    const key = this._key(sessionId, name);
    this._releaseLease(key);
    const createdAt = this._now();
    const expiresAt = createdAt + this._leaseMs;
    const lease = {
      name,
      kind: secretKind,
      label,
      reason,
      allowedOrigins: new Set(allowedOrigins),
      sessionId,
      buffer,
      createdAt,
      expiresAt,
      timer: null,
    };
    this._leases.set(key, lease);
    lease.timer = this._arm(this._setTimer(() => this._expireLease(key), this._leaseMs));
    return lease;
  }

  _settlePending(id, outcome) {
    const pending = this._pending.get(id);
    if (!pending) return false;
    this._pending.delete(id);
    this._clearTimer(pending.timer);
    if (pending.signal && pending.onAbort) pending.signal.removeEventListener('abort', pending.onAbort);
    pending.resolve(outcome);
    return true;
  }

  _expirePending(id) {
    const pending = this._pending.get(id);
    if (!pending) return;
    if (this._now() < pending.expiresAt) {
      pending.timer = this._arm(this._setTimer(() => this._expirePending(id), pending.expiresAt - this._now()));
      return;
    }
    if (pending.kind === 'approval') {
      this._settlePending(id, { approved: false, reason: 'expired' });
    } else {
      this._settlePending(id, { status: 'expired' });
    }
  }

  _newPending(fields, signal, deadline) {
    const id = this._randomId();
    const createdAt = this._now();
    const expiresAt = Math.min(createdAt + this._pendingMs, typeof deadline === 'number' ? deadline : Number.POSITIVE_INFINITY);
    return new Promise(resolve => {
      const pending = { ...fields, id, createdAt, expiresAt, resolve, signal, onAbort: null, timer: null };
      if (signal) {
        pending.onAbort = () => {
          if (pending.kind === 'approval') {
            this._settlePending(id, { approved: false, reason: 'cancelled' });
          } else {
            this._settlePending(id, { status: 'cancelled' });
          }
        };
        signal.addEventListener('abort', pending.onAbort, { once: true });
      }
      pending.timer = this._arm(this._setTimer(() => this._expirePending(id), Math.max(0, expiresAt - createdAt)));
      this._pending.set(id, pending);
      if (signal?.aborted) pending.onAbort();
    });
  }

  submit(requestId, value, remember) {
    this._assertLive();
    if (typeof requestId !== 'string' || requestId === '') throw new BrokerError('requestId is required');
    const pending = this._pending.get(requestId);
    if (!pending) throw new BrokerError('This secure input request is no longer waiting', 404, 'not_pending');
    if (pending.kind !== 'input') throw new BrokerError('This request does not accept a secret value', 409, 'not_input_request');
    if (typeof value !== 'string') throw new BrokerError('value must be a string');
    if (value.length === 0) throw new BrokerError('The secret cannot be empty');
    if (value.length > this._maxSecretChars) throw new BrokerError(`The secret is too long (max ${this._maxSecretChars} characters)`);
    if (typeof remember !== 'boolean') throw new BrokerError('remember must be true or false');
    const buffer = Buffer.from(value, 'utf8');
    if (buffer.length > this._maxSecretBytes) {
      buffer.fill(0);
      throw new BrokerError('The secret is too long');
    }
    if (remember) {
      const lease = this._storeLease({
        sessionId: pending.sessionId,
        name: pending.name,
        secretKind: pending.secretKind,
        label: pending.label,
        reason: pending.reason,
        allowedOrigins: pending.allowedOrigins,
        buffer,
      });
      const expiresAt = iso(lease.expiresAt);
      this._settlePending(requestId, { status: 'provided', name: pending.name, remembered: true, expiresAt });
      return { accepted: true, remembered: true, expiresAt, rememberSeconds: Math.round(this._leaseMs / 1000) };
    }
    this._settlePending(requestId, { status: 'provided', name: pending.name, remembered: false, buffer });
    return { accepted: true, remembered: false };
  }

  cancel(requestId) {
    this._assertLive();
    if (typeof requestId !== 'string' || requestId === '') throw new BrokerError('requestId is required');
    const pending = this._pending.get(requestId);
    if (!pending) throw new BrokerError('This request is no longer waiting', 404, 'not_pending');
    if (pending.kind === 'approval') {
      this._settlePending(requestId, { approved: false, reason: 'cancelled' });
    } else {
      this._settlePending(requestId, { status: 'cancelled' });
    }
    return { cancelled: true };
  }

  _commandSecretNames(command) {
    return [...new Set([
      ...(command.env ?? []).map(entry => entry.secretName),
      ...(command.files ?? []).map(entry => entry.secretName),
      ...(command.stdin ? [command.stdin] : []),
    ])];
  }

  approve(requestId) {
    this._assertLive();
    if (typeof requestId !== 'string' || requestId === '') throw new BrokerError('requestId is required');
    const pending = this._pending.get(requestId);
    if (!pending) throw new BrokerError('This request is no longer waiting', 404, 'not_pending');
    if (pending.kind !== 'approval') throw new BrokerError('This request is not a command approval', 409, 'not_approval');
    if (this._now() >= pending.expiresAt) {
      this._expirePending(requestId);
      throw new BrokerError('This approval request has expired', 410, 'not_pending');
    }
    for (const secretName of this._commandSecretNames(pending.command)) {
      try {
        this._lease(pending.sessionId, secretName);
      } catch (error) {
        if (error instanceof BrokerError && (error.code === 'secret_expired' || error.code === 'secret_not_found')) {
          throw new BrokerError('A remembered secret expired before you approved this command. Ask the agent to request it again.', 410, 'lease_expired');
        }
        throw error;
      }
    }
    this._settlePending(requestId, { approved: true });
    return { approved: true };
  }

  pending() {
    this._assertLive();
    const queued = [...this._pending.values()].sort((left, right) => left.createdAt - right.createdAt);
    const first = queued[0];
    if (!first) return { pending: null };
    const base = {
      id: first.id,
      kind: first.kind,
      sessionId: first.sessionId,
      queueLength: queued.length,
      createdAt: first.createdAt,
      expiresAt: first.expiresAt,
    };
    if (first.kind === 'input') {
      return {
        pending: {
          ...base,
          name: first.name,
          label: first.label,
          secretKind: first.secretKind,
          reason: first.reason,
          allowedOrigins: first.allowedOrigins,
          action: first.action,
        },
      };
    }
    return {
      pending: {
        ...base,
        label: 'Approve command',
        reason: first.reason,
        command: first.command,
      },
    };
  }

  status(sessionId) {
    this._assertLive();
    requireText(sessionId, 'sessionId', { max: 512 });
    const now = this._now();
    const secrets = [];
    for (const [key, lease] of this._leases) {
      if (lease.sessionId !== sessionId) continue;
      if (now >= lease.expiresAt) {
        this._releaseLease(key);
        continue;
      }
      secrets.push({
        name: lease.name,
        kind: lease.kind,
        label: lease.label,
        allowedOrigins: [...lease.allowedOrigins],
        createdAt: iso(lease.createdAt),
        expiresAt: iso(lease.expiresAt),
        remainingSeconds: Math.max(0, Math.ceil((lease.expiresAt - now) / 1000)),
      });
    }
    return { secrets };
  }

  forget(sessionId, name) {
    this._assertLive();
    requireText(sessionId, 'sessionId', { max: 512 });
    const removed = [];
    if (name !== undefined && name !== null && name !== '') {
      validateName(name);
      const key = this._key(sessionId, name);
      if (this._leases.has(key)) {
        this._releaseLease(key);
        removed.push(name);
      }
    } else {
      for (const [key, lease] of [...this._leases]) {
        if (lease.sessionId !== sessionId) continue;
        this._releaseLease(key);
        removed.push(lease.name);
      }
    }
    return { removed, remaining: this.status(sessionId).secrets.length };
  }

  _prepareHttp({ url, method, header, prefix, headers, body, timeoutMs } = {}) {
    const target = parseTargetUrl(url);
    const verb = String(method ?? 'GET').toUpperCase();
    if (!HTTP_METHODS.has(verb)) throw new BrokerError('method must be GET, POST, PUT, PATCH, DELETE, HEAD or OPTIONS');
    const headerName = header === undefined || header === null || header === '' ? 'Authorization' : requireText(header, 'header', { max: 128 });
    if (!HEADER_NAME_RE.test(headerName)) throw new BrokerError('header is not a valid header name');
    if (FORBIDDEN_REQUEST_HEADERS.has(headerName.toLowerCase())) throw new BrokerError(`The ${headerName} header cannot carry a secret`);
    const headerPrefix = prefix === undefined || prefix === null ? '' : requireText(prefix, 'prefix', { max: 64, min: 0, trim: false });
    if (/[\r\n\0]/.test(headerPrefix)) throw new BrokerError('prefix must not contain line breaks');
    const outgoingHeaders = {};
    if (headers !== undefined && headers !== null) {
      if (!isRecord(headers)) throw new BrokerError('headers must be an object of string values');
      const entries = Object.entries(headers);
      if (entries.length > 32) throw new BrokerError('Too many headers (max 32)');
      for (const [key, value] of entries) {
        if (!HEADER_NAME_RE.test(key)) throw new BrokerError(`Invalid header name: ${key.slice(0, 80)}`);
        if (FORBIDDEN_REQUEST_HEADERS.has(key.toLowerCase())) throw new BrokerError(`Header ${key} is not allowed`);
        if (key.toLowerCase() === headerName.toLowerCase()) throw new BrokerError('headers must not redefine the secret header');
        if (typeof value !== 'string' || /[\r\n\0]/.test(value) || value.length > 4096) {
          throw new BrokerError(`Invalid value for header ${key}`);
        }
        outgoingHeaders[key] = value;
      }
    }
    let requestBody;
    if (body !== undefined && body !== null) {
      if (typeof body !== 'string') throw new BrokerError('body must be a string');
      if (body.length > 1024 * 1024) throw new BrokerError('body is too long (max 1 MiB)');
      if (verb === 'GET' || verb === 'HEAD') throw new BrokerError('GET and HEAD requests cannot carry a body');
      requestBody = body;
    }
    const budget = timeoutMs === undefined || timeoutMs === null ? 30000 : Number(timeoutMs);
    if (!Number.isFinite(budget) || budget < 1000 || budget > 120000) throw new BrokerError('timeoutMs must be between 1000 and 120000');
    return { target, verb, headerName, headerPrefix, outgoingHeaders, requestBody, budget };
  }

  _httpAction(prepared) {
    return {
      type: 'http',
      url: prepared.target.url,
      origin: prepared.target.origin,
      method: prepared.verb,
      header: prepared.headerName,
      prefix: prepared.headerPrefix,
      bodyLength: prepared.requestBody === undefined ? 0 : prepared.requestBody.length,
      headerNames: Object.keys(prepared.outgoingHeaders),
    };
  }

  async _executeHttp(sessionId, lease, prepared, signal) {
    const secretText = lease.buffer.toString('utf8');
    if (/[\r\n\0]/.test(secretText)) throw new BrokerError('This secret contains line breaks or NUL and cannot be sent as an HTTP header');
    if (lease.buffer.length > 8192) throw new BrokerError('This secret is too long to send as an HTTP header');
    const outgoingHeaders = { ...prepared.outgoingHeaders };
    outgoingHeaders[prepared.headerName] = prepared.headerPrefix + secretText;
    const controller = new AbortController();
    let timedOut = false;
    const timer = this._arm(this._setTimer(() => {
      timedOut = true;
      controller.abort();
    }, prepared.budget));
    const onAbort = () => controller.abort();
    if (signal) {
      if (signal.aborted) controller.abort();
      else signal.addEventListener('abort', onAbort, { once: true });
    }
    const views = [...this._sessionViews(sessionId), secretView(lease.name, lease.buffer)];
    try {
      let response;
      try {
        response = await this._fetch(prepared.target.url, {
          method: prepared.verb,
          headers: outgoingHeaders,
          body: prepared.requestBody,
          redirect: 'manual',
          signal: controller.signal,
        });
      } catch (error) {
        if (timedOut) throw new BrokerError(`HTTP request timed out after ${prepared.budget}ms`, 504, 'timeout');
        if (signal?.aborted) throw new BrokerError('HTTP request was cancelled', 499, 'cancelled');
        const reason = error?.cause?.code ?? error?.code ?? error?.message ?? 'network error';
        throw new BrokerError(`HTTP request failed: ${redactText(String(reason), views)}`, 502, 'network');
      }

      let responseBody = '';
      let truncated = false;
      if (response.body && prepared.verb !== 'HEAD') {
        const reader = response.body.getReader();
        const chunks = [];
        let bytes = 0;
        try {
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            if (!value) continue;
            const chunk = Buffer.from(value);
            if (bytes + chunk.length > MAX_RESPONSE_BYTES) {
              chunks.push(chunk.subarray(0, MAX_RESPONSE_BYTES - bytes));
              bytes = MAX_RESPONSE_BYTES;
              truncated = true;
              await reader.cancel().catch(() => {});
              break;
            }
            chunks.push(chunk);
            bytes += chunk.length;
          }
        } catch (error) {
          if (timedOut) throw new BrokerError(`HTTP request timed out after ${prepared.budget}ms`, 504, 'timeout');
          if (signal?.aborted) throw new BrokerError('HTTP request was cancelled', 499, 'cancelled');
          throw new BrokerError(`Reading the HTTP response failed: ${redactText(String(error?.message ?? 'stream error'), views)}`, 502, 'network');
        }
        responseBody = redactText(Buffer.concat(chunks).toString('utf8'), views);
        if (responseBody.length > MAX_OUTPUT_CHARS) {
          responseBody = responseBody.slice(0, MAX_OUTPUT_CHARS);
          truncated = true;
        }
      }
      const location = response.headers.get('location');
      return {
        status: 'completed',
        name: lease.name,
        origin: prepared.target.origin,
        httpStatus: response.status,
        ok: response.ok,
        contentType: redactText(response.headers.get('content-type') ?? '', views),
        location: location === null ? null : redactText(location, views),
        body: responseBody,
        truncated,
      };
    } finally {
      this._clearTimer(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
    }
  }

  async useHttp(input = {}) {
    this._assertLive();
    const { sessionId, name, signal } = input;
    requireText(sessionId, 'sessionId', { max: 512 });
    validateName(name);
    const prepared = this._prepareHttp(input);
    let allowedOrigins = normalizeOrigins(input.allowedOrigins);
    if (allowedOrigins.length === 0) allowedOrigins = [prepared.target.origin];
    else if (!allowedOrigins.includes(prepared.target.origin)) {
      throw new BrokerError(`allowedOrigins must include the target origin ${prepared.target.origin}`);
    }

    const existing = this._activeLease(sessionId, name);
    if (existing) {
      if (!existing.allowedOrigins.has(prepared.target.origin)) {
        throw new BrokerError(`Origin ${prepared.target.origin} was not approved for remembered secret "${name}". Call forget for that name, then ask again with this origin.`, 403, 'origin_not_allowed');
      }
      const result = await this._executeHttp(sessionId, existing, prepared, signal);
      return { ...result, remembered: true, rememberedLeaseExpiresAt: iso(existing.expiresAt) };
    }

    if (!SECRET_KINDS.has(input.kind)) throw new BrokerError('kind is required when asking the user for a new secret (api_key, password, private_key or text)');
    const cleanReason = requireText(input.reason, 'reason', { max: 500 });
    const cleanLabel = input.label === undefined || input.label === null || input.label === '' ? name : requireText(input.label, 'label', { max: 100 });
    if (signal?.aborted) return { status: 'cancelled', executed: false };

    const outcome = await this._newPending({
      kind: 'input',
      sessionId,
      name,
      secretKind: input.kind,
      label: cleanLabel,
      reason: cleanReason,
      allowedOrigins,
      action: this._httpAction(prepared),
    }, signal);
    if (outcome.status !== 'provided') return { status: outcome.status, executed: false };

    const remembered = outcome.remembered === true;
    const lease = remembered
      ? this._lease(sessionId, name)
      : { name, sessionId, allowedOrigins: new Set(allowedOrigins), buffer: outcome.buffer };
    try {
      const result = await this._executeHttp(sessionId, lease, prepared, signal);
      return remembered
        ? { ...result, remembered: true, rememberedLeaseExpiresAt: iso(lease.expiresAt) }
        : { ...result, remembered: false };
    } finally {
      if (!remembered) outcome.buffer.fill(0);
    }
  }

  _collectInputs({ env, files, stdin }) {
    const envEntries = [];
    const fileEntries = [];
    const usedEnv = new Set();
    const envMap = env === undefined || env === null ? {} : env;
    const fileMap = files === undefined || files === null ? {} : files;
    if (!isRecord(envMap)) throw new BrokerError('env must be an object mapping environment names to secret names');
    if (!isRecord(fileMap)) throw new BrokerError('files must be an object mapping environment names to secret names');
    for (const [envName, secretName] of Object.entries(envMap)) {
      validateEnvName(envName, 'env key');
      validateName(secretName);
      if (RESERVED_ENV.has(envName) || envName.startsWith('DSH_')) throw new BrokerError(`Environment variable ${envName} is reserved`);
      if (usedEnv.has(envName)) throw new BrokerError(`Environment variable ${envName} is listed twice`);
      usedEnv.add(envName);
      envEntries.push({ envName, secretName });
    }
    for (const [envName, secretName] of Object.entries(fileMap)) {
      validateEnvName(envName, 'files key');
      validateName(secretName);
      if (envName.startsWith('DSH_')) throw new BrokerError(`Environment variable ${envName} is reserved`);
      if (usedEnv.has(envName)) throw new BrokerError(`Environment variable ${envName} is listed twice`);
      usedEnv.add(envName);
      fileEntries.push({ envName, secretName });
    }
    let stdinName = null;
    if (stdin !== undefined && stdin !== null && stdin !== '') stdinName = validateName(stdin);
    const names = [...envEntries.map(e => e.secretName), ...fileEntries.map(e => e.secretName), ...(stdinName ? [stdinName] : [])];
    if (names.length === 0) throw new BrokerError('Reference at least one secret through env, files or stdin');
    if (names.length > 16) throw new BrokerError('At most 16 secret inputs may be used in one command');
    return { envEntries, fileEntries, stdinName, names: [...new Set(names)] };
  }

  _runEntries(collected, sessionId, temporary, stdinCopies) {
    const bufferFor = name => {
      if (temporary && name === temporary.name) return temporary.buffer;
      return this._lease(sessionId, name).buffer;
    };
    const envEntries = collected.envEntries.map(entry => ({
      envName: entry.envName,
      secretName: entry.secretName,
      buffer: bufferFor(entry.secretName),
    }));
    const fileEntries = collected.fileEntries.map(entry => ({
      envName: entry.envName,
      secretName: entry.secretName,
      buffer: bufferFor(entry.secretName),
    }));
    let stdinEntry = null;
    if (collected.stdinName) {
      const name = collected.stdinName;
      const buffer = temporary && name === temporary.name
        ? Buffer.from(temporary.buffer)
        : Buffer.from(this._lease(sessionId, name).buffer);
      stdinCopies.push(buffer);
      stdinEntry = { secretName: name, buffer };
    }
    return { envEntries, fileEntries, stdinEntry };
  }

  async useRun(input = {}) {
    this._assertLive();
    const { sessionId, signal } = input;
    requireText(sessionId, 'sessionId', { max: 512 });
    const cleanProgram = requireText(input.program, 'program', { max: 512 });
    const cleanArgs = asStringArray(input.args, 'args', 256, 8192);
    if (cleanArgs.reduce((total, arg) => total + arg.length, 0) > 65536) throw new BrokerError('args are too long');
    const cleanCwd = requireText(input.cwd, 'cwd', { max: 4096 });
    if (!fs.existsSync(cleanCwd) || !fs.statSync(cleanCwd).isDirectory()) throw new BrokerError('cwd is not an existing directory');
    const cleanReason = requireText(input.reason, 'reason', { max: 500 });
    const budget = input.timeoutMs === undefined || input.timeoutMs === null ? 120000 : Number(input.timeoutMs);
    if (!Number.isInteger(budget) || budget < 1000 || budget > 600000) throw new BrokerError('timeoutMs must be an integer between 1000 and 600000');
    const collected = this._collectInputs(input);
    const command = {
      program: cleanProgram,
      args: cleanArgs,
      cwd: cleanCwd,
      timeoutMs: budget,
      env: collected.envEntries.map(entry => ({ envName: entry.envName, secretName: entry.secretName })),
      files: collected.fileEntries.map(entry => ({ envName: entry.envName, secretName: entry.secretName })),
      stdin: collected.stdinName,
    };
    if (signal?.aborted) return { status: 'cancelled', reason: 'aborted', executed: false };

    const missing = [];
    const expiries = [];
    for (const secretName of collected.names) {
      const lease = this._activeLease(sessionId, secretName);
      if (lease) expiries.push(lease.expiresAt);
      else missing.push(secretName);
    }
    if (missing.length > 1) {
      throw new BrokerError(`Only one new secret can be entered at a time; not remembered: ${missing.join(', ')}. Ask for them in separate requests first.`);
    }
    if (missing.length === 1) {
      const missingName = missing[0];
      if (input.name !== missingName) {
        throw new BrokerError(`Secret "${missingName}" is not remembered. Set name to "${missingName}" and provide kind and reason to ask for it in this dialog.`);
      }
      if (!SECRET_KINDS.has(input.kind)) throw new BrokerError('kind is required when asking the user for a new secret (api_key, password, private_key or text)');
      const cleanLabel = input.label === undefined || input.label === null || input.label === '' ? missingName : requireText(input.label, 'label', { max: 100 });
      const deadline = Math.min(this._now() + this._pendingMs, ...expiries);
      const outcome = await this._newPending({
        kind: 'input',
        sessionId,
        name: missingName,
        secretKind: input.kind,
        label: cleanLabel,
        reason: cleanReason,
        allowedOrigins: [],
        action: { type: 'run', command },
      }, signal, deadline);
      if (outcome.status !== 'provided') return { status: outcome.status, executed: false };
      const remembered = outcome.remembered === true;
      const stdinCopies = [];
      try {
        const entries = this._runEntries(collected, sessionId, remembered ? null : { name: missingName, buffer: outcome.buffer }, stdinCopies);
        const result = await this._runCommand({ ...command, ...entries, signal });
        return remembered
          ? { status: 'completed', executed: true, remembered: true, rememberedLeaseExpiresAt: outcome.expiresAt, ...result }
          : { status: 'completed', executed: true, remembered: false, ...result };
      } finally {
        if (!remembered) outcome.buffer.fill(0);
        for (const copy of stdinCopies) copy.fill(0);
      }
    }

    const deadline = Math.min(this._now() + this._pendingMs, ...expiries);
    const outcome = await this._newPending({
      kind: 'approval',
      sessionId,
      reason: cleanReason,
      command,
    }, signal, deadline);
    if (!outcome.approved) {
      return { status: outcome.reason === 'expired' ? 'expired' : 'cancelled', reason: outcome.reason, executed: false };
    }
    if (signal?.aborted) return { status: 'cancelled', reason: 'aborted', executed: false };
    const stdinCopies = [];
    try {
      const entries = this._runEntries(collected, sessionId, null, stdinCopies);
      const result = await this._runCommand({ ...command, ...entries, signal });
      return { status: 'completed', executed: true, remembered: true, ...result };
    } finally {
      for (const copy of stdinCopies) copy.fill(0);
    }
  }

  dispose() {
    if (this._disposed) return;
    this._disposed = true;
    for (const id of [...this._pending.keys()]) {
      const pending = this._pending.get(id);
      if (pending.kind === 'approval') this._settlePending(id, { approved: false, reason: 'shutting_down' });
      else this._settlePending(id, { status: 'cancelled', reason: 'shutting_down' });
    }
    for (const key of [...this._leases.keys()]) this._releaseLease(key);
  }
}
