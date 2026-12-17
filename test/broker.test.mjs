import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import {
  LEASE_MS,
  PENDING_MS,
  SecureInputBroker,
} from '../lib/broker.js';
import { sanitizedBaseEnv } from '../lib/command.js';
import { normalizeOrigin } from '../lib/origins.js';

const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

async function waitFor(predicate, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const result = predicate();
    if (result) return result;
    await wait(5);
  }
  throw new Error('timed out waiting for condition');
}

async function nextPending(broker, kind) {
  return waitFor(() => {
    const pending = broker.pending().pending;
    return pending && (!kind || pending.kind === kind) ? pending : null;
  });
}

async function startServer(handler) {
  const requests = [];
  const server = http.createServer((req, res) => {
    requests.push({ url: req.url, method: req.method, authorization: req.headers.authorization, custom: req.headers['x-custom'] });
    handler(req, res, requests);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  return {
    server,
    requests,
    origin: `http://127.0.0.1:${server.address().port}`,
    close: () => new Promise(resolve => server.close(resolve)),
  };
}

function echoHandler(fixtureValue) {
  return (req, res) => {
    if (req.url === '/redirect') {
      res.writeHead(302, { location: `/should-not-hit?value=${fixtureValue}` });
      res.end('redirecting');
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json', location: `/next?value=${fixtureValue}` });
    res.end(JSON.stringify({ received: req.headers.authorization, custom: req.headers['x-custom'] }));
  };
}

test('defaults are ten minutes and validation rejects unsafe inputs', async () => {
  assert.equal(LEASE_MS, 10 * 60 * 1000);
  assert.equal(PENDING_MS, 10 * 60 * 1000);
  assert.equal(normalizeOrigin('https://api.example.test'), 'https://api.example.test');
  assert.equal(normalizeOrigin('http://127.0.0.1:8080'), 'http://127.0.0.1:8080');
  assert.throws(() => normalizeOrigin('http://api.example.test'), /must use https/);
  assert.throws(() => normalizeOrigin('https://api.example.test/path'), /only scheme, host/);
  assert.throws(() => normalizeOrigin('https://' + 'user:pass@api.example.test'), /must not contain credentials/);
  assert.throws(() => normalizeOrigin('https://api.example.test?x=1'), /query or fragment/);
  const broker = new SecureInputBroker();
  await assert.rejects(() => broker.useHttp({ sessionId: 'session-a', name: 'bad name', url: 'https://api.example.test', kind: 'api_key', reason: 'x' }), /name must start/);
  await assert.rejects(() => broker.useHttp({ sessionId: 'session-a', name: 'good_name', url: 'http://example.test', kind: 'api_key', reason: 'x' }), /must use https/);
  await assert.rejects(() => broker.useHttp({ sessionId: 'session-a', name: 'good_name', url: 'https://api.example.test', reason: 'x' }), /kind is required/);
  broker.dispose();
});

test('HTTP first send is one-time: value is used once, redacted, and deleted from Host memory', async () => {
  const fixtureValue = 'one-time-http-secret-42';
  const srv = await startServer(echoHandler(fixtureValue));
  const broker = new SecureInputBroker();
  try {
    const promise = broker.useHttp({
      sessionId: 'session-a',
      name: 'api_key',
      kind: 'api_key',
      label: 'Production API key',
      reason: 'Call the test API once',
      url: `${srv.origin}/echo?x=1`,
      method: 'POST',
      header: 'Authorization',
      prefix: 'Bearer ',
      headers: { 'X-Custom': 'kept' },
      body: '{"hello":"world"}',
      signal: new AbortController().signal,
    });
    const pending = await nextPending(broker, 'input');
    assert.equal(pending.name, 'api_key');
    assert.equal(pending.secretKind, 'api_key');
    assert.equal(pending.label, 'Production API key');
    assert.equal(pending.action.type, 'http');
    assert.equal(pending.action.method, 'POST');
    assert.equal(pending.action.url, `${srv.origin}/echo?x=1`);
    assert.equal(pending.action.origin, srv.origin);
    assert.equal(pending.action.header, 'Authorization');
    assert.equal(pending.action.prefix, 'Bearer ');
    assert.deepEqual(pending.allowedOrigins, [srv.origin]);
    assert.equal(pending.queueLength, 1);
    assert.equal(JSON.stringify(pending).includes(fixtureValue), false);

    assert.throws(() => broker.submit(pending.id, '', false), /cannot be empty/);
    assert.throws(() => broker.submit(pending.id, fixtureValue, 'yes'), /remember must be true or false/);
    assert.ok(broker.pending().pending, 'invalid submissions leave the dialog pending');

    const receipt = broker.submit(pending.id, fixtureValue, false);
    assert.deepEqual(receipt, { accepted: true, remembered: false });
    assert.equal(JSON.stringify(receipt).includes(fixtureValue), false);
    const result = await promise;
    assert.equal(result.status, 'completed');
    assert.equal(result.executed, undefined);
    assert.equal(result.httpStatus, 200);
    assert.equal(result.ok, true);
    assert.equal(result.remembered, false);
    assert.equal(srv.requests.length, 1);
    assert.equal(srv.requests[0].method, 'POST');
    assert.equal(srv.requests[0].authorization, `Bearer ${fixtureValue}`);
    assert.equal(srv.requests[0].custom, 'kept');
    assert.ok(result.body.includes('[secret:api_key]'));
    assert.ok(result.location.includes('[secret:api_key]'));
    assert.equal(JSON.stringify(result).includes(fixtureValue), false);
    assert.deepEqual(broker.status('session-a').secrets, []);
    assert.equal(broker._leases.size, 0);
    assert.equal(broker.pending().pending, null);

    const second = broker.useHttp({
      sessionId: 'session-a',
      name: 'api_key',
      kind: 'api_key',
      reason: 'Ask again after the one-time value was deleted',
      url: `${srv.origin}/echo`,
    });
    const secondPending = await nextPending(broker, 'input');
    assert.equal(secondPending.name, 'api_key');
    broker.cancel(secondPending.id);
    assert.equal((await second).status, 'cancelled');
  } finally {
    broker.dispose();
    await srv.close();
  }
});

test('HTTP remember checkbox keeps a 10-minute session lease, reuses it only for approved origins, and expires to zeros', async () => {
  const fixtureValue = 'remembered-http-secret-77';
  const srv = await startServer(echoHandler(fixtureValue));
  const broker = new SecureInputBroker();
  try {
    const first = broker.useHttp({
      sessionId: 'session-a',
      name: 'api_key',
      kind: 'api_key',
      label: 'Remembered key',
      reason: 'Remember this key for repeated API calls',
      url: `${srv.origin}/echo`,
      header: 'Authorization',
      prefix: 'Bearer ',
      allowedOrigins: [srv.origin, 'https://extra.example.test'],
    });
    const pending = await nextPending(broker, 'input');
    assert.deepEqual(pending.allowedOrigins, [srv.origin, 'https://extra.example.test']);
    const receipt = broker.submit(pending.id, fixtureValue, true);
    assert.equal(receipt.accepted, true);
    assert.equal(receipt.remembered, true);
    assert.equal(receipt.rememberSeconds, 600);
    assert.equal(JSON.stringify(receipt).includes(fixtureValue), false);
    const result = await first;
    assert.equal(result.status, 'completed');
    assert.equal(result.remembered, true);
    assert.ok(Math.abs(new Date(result.rememberedLeaseExpiresAt).getTime() - (Date.now() + LEASE_MS)) < 2000);
    const status = broker.status('session-a');
    assert.equal(status.secrets.length, 1);
    assert.deepEqual(status.secrets.find(entry => entry.name === 'api_key').allowedOrigins, [srv.origin, 'https://extra.example.test']);
    assert.equal(JSON.stringify(status).includes(fixtureValue), false);

    const reuse = await broker.useHttp({ sessionId: 'session-a', name: 'api_key', url: `${srv.origin}/echo`, method: 'GET', header: 'Authorization', prefix: 'Bearer ' });
    assert.equal(broker.pending().pending, null, 'a remembered http use does not open a dialog');
    assert.equal(reuse.status, 'completed');
    assert.equal(reuse.remembered, true);
    assert.equal(srv.requests.length, 2);
    assert.equal(srv.requests[1].authorization, `Bearer ${fixtureValue}`);

    const redirect = await broker.useHttp({ sessionId: 'session-a', name: 'api_key', url: `${srv.origin}/redirect` });
    assert.equal(redirect.httpStatus, 302);
    assert.equal(srv.requests.some(item => item.url.startsWith('/should-not-hit')), false);
    assert.ok(redirect.location.includes('[secret:api_key]'));

    await assert.rejects(
      () => broker.useHttp({ sessionId: 'session-a', name: 'api_key', url: 'https://other.example.test/steal' }),
      /was not approved/,
    );

    const otherSession = broker.useHttp({
      sessionId: 'session-b',
      name: 'api_key',
      kind: 'api_key',
      reason: 'Another session must ask separately',
      url: `${srv.origin}/echo`,
    });
    const otherPending = await nextPending(broker, 'input');
    assert.equal(otherPending.name, 'api_key');
    broker.cancel(otherPending.id);
    assert.equal((await otherSession).status, 'cancelled');
    assert.equal(broker.status('session-a').secrets.length, 1, 'cancelling another pending dialog does not clear existing leases');
  } finally {
    broker.dispose();
    await srv.close();
  }

  const short = new SecureInputBroker({ leaseMs: 120 });
  const srv2 = await startServer(echoHandler(fixtureValue));
  try {
    const promise = short.useHttp({ sessionId: 'session-a', name: 'short_key', kind: 'text', reason: 'Short lease', url: `${srv2.origin}/echo` });
    const pending = await nextPending(short, 'input');
    short.submit(pending.id, fixtureValue, true);
    await promise;
    const key = 'session-a\u0000short_key';
    const original = short._leases.get(key).buffer;
    assert.ok(original.toString('utf8').includes(fixtureValue));
    await wait(160);
    assert.deepEqual(short.status('session-a').secrets, []);
    assert.equal(short._leases.has(key), false);
    assert.ok(original.every(byte => byte === 0));
  } finally {
    short.dispose();
    await srv2.close();
  }
});

test('input dialog cancel, abort and expiry clean up without executing', async () => {
  const broker = new SecureInputBroker({ pendingMs: 40 });
  try {
    const cancelledPromise = broker.useHttp({ sessionId: 'session-a', name: 'cancelled_key', kind: 'text', reason: 'Cancel me', url: 'https://api.example.test/v1' });
    const cancelled = await nextPending(broker, 'input');
    assert.deepEqual(broker.cancel(cancelled.id), { cancelled: true });
    assert.deepEqual(await cancelledPromise, { status: 'cancelled', executed: false });
    assert.equal(broker.pending().pending, null);
    assert.throws(() => broker.submit(cancelled.id, 'late-value', false), /no longer waiting/);

    const controller = new AbortController();
    const abortedPromise = broker.useHttp({ sessionId: 'session-a', name: 'aborted_key', kind: 'text', reason: 'Abort me', url: 'https://api.example.test/v1', signal: controller.signal });
    const aborted = await nextPending(broker, 'input');
    controller.abort();
    assert.deepEqual(await abortedPromise, { status: 'cancelled', executed: false });
    assert.equal(broker.pending().pending, null);

    const expiredPromise = broker.useHttp({ sessionId: 'session-a', name: 'expired_key', kind: 'text', reason: 'Expire me', url: 'https://api.example.test/v1' });
    await nextPending(broker, 'input');
    const expired = await expiredPromise;
    assert.equal(expired.status, 'expired');
    assert.equal(expired.executed, false);
    assert.equal(broker.pending().pending, null);
  } finally {
    broker.dispose();
  }
});

test('run first send via env is one-time, redacts exact output, and uses a sanitized environment', async () => {
  const broker = new SecureInputBroker();
  const fixtureValue = 'command-secret-value-123';
  try {
    const promise = broker.useRun({
      sessionId: 'session-a',
      name: 'service_token',
      kind: 'api_key',
      label: 'Service token',
      reason: 'Use the service token once',
      program: process.execPath,
      args: ['-e', 'console.log("out=" + process.env.MY_TOKEN); console.error("err=" + process.env.MY_TOKEN); console.log("home=" + Boolean(process.env.HOME))'],
      cwd: process.cwd(),
      env: { MY_TOKEN: 'service_token' },
      timeoutMs: 5000,
    });
    const pending = await nextPending(broker, 'input');
    assert.equal(pending.action.type, 'run');
    assert.equal(pending.action.command.program, process.execPath);
    assert.deepEqual(pending.action.command.env, [{ envName: 'MY_TOKEN', secretName: 'service_token' }]);
    assert.equal(JSON.stringify(pending).includes(fixtureValue), false);
    broker.submit(pending.id, fixtureValue, false);
    const result = await promise;
    assert.equal(result.status, 'completed');
    assert.equal(result.executed, true);
    assert.equal(result.remembered, false);
    assert.equal(result.outcome, 'exited');
    assert.equal(result.exitCode, 0);
    assert.match(result.stdout, /out=\[secret:service_token\]/);
    assert.match(result.stderr, /err=\[secret:service_token\]/);
    assert.match(result.stdout, /home=true/);
    assert.equal(JSON.stringify(result).includes(fixtureValue), false);
    assert.deepEqual(broker.status('session-a').secrets, []);

    const env = sanitizedBaseEnv({ PATH: '/bin', HOME: '/home/test', SECRET_AMBIENT: 'do-not-pass', DSH_TOKEN: 'do-not-pass', LC_CTYPE: 'UTF-8' });
    assert.deepEqual(env, { PATH: '/bin', HOME: '/home/test', LC_CTYPE: 'UTF-8' });
  } finally {
    broker.dispose();
  }
});

test('remembered command needs only an approval dialog each run; cancel and approval expiry do not execute', async () => {
  const broker = new SecureInputBroker({ pendingMs: 60 });
  const fixtureValue = 'remembered-run-secret-55';
  try {
    const first = broker.useRun({
      sessionId: 'session-a',
      name: 'cli_token',
      kind: 'api_key',
      reason: 'First command and remember it',
      program: process.execPath,
      args: ['-e', 'console.log("first=" + process.env.CLI_TOKEN)'],
      cwd: process.cwd(),
      env: { CLI_TOKEN: 'cli_token' },
      timeoutMs: 5000,
    });
    const input = await nextPending(broker, 'input');
    broker.submit(input.id, fixtureValue, true);
    const firstResult = await first;
    assert.equal(firstResult.status, 'completed');
    assert.equal(firstResult.remembered, true);
    assert.match(firstResult.stdout, /first=\[secret:cli_token\]/);
    assert.equal(broker.status('session-a').secrets.length, 1);
    assert.equal(JSON.stringify(firstResult).includes(fixtureValue), false);

    const second = broker.useRun({
      sessionId: 'session-a',
      name: 'cli_token',
      reason: 'Second command uses the remembered value',
      program: process.execPath,
      args: ['-e', 'console.error("second=" + process.env.CLI_TOKEN)'],
      cwd: process.cwd(),
      env: { CLI_TOKEN: 'cli_token' },
      timeoutMs: 5000,
    });
    const approval = await nextPending(broker, 'approval');
    assert.equal(approval.command.program, process.execPath);
    assert.equal(JSON.stringify(approval).includes(fixtureValue), false);
    broker.approve(approval.id);
    const secondResult = await second;
    assert.equal(secondResult.status, 'completed');
    assert.equal(secondResult.remembered, true);
    assert.match(secondResult.stderr, /second=\[secret:cli_token\]/);
    assert.equal(JSON.stringify(secondResult).includes(fixtureValue), false);

    const cancelled = broker.useRun({
      sessionId: 'session-a',
      name: 'cli_token',
      reason: 'Cancel this command',
      program: process.execPath,
      args: ['-e', 'console.log("SHOULD_NOT_RUN")'],
      cwd: process.cwd(),
      env: { CLI_TOKEN: 'cli_token' },
      timeoutMs: 5000,
    });
    const cancelledApproval = await nextPending(broker, 'approval');
    broker.cancel(cancelledApproval.id);
    const cancelledResult = await cancelled;
    assert.equal(cancelledResult.status, 'cancelled');
    assert.equal(cancelledResult.executed, false);
    assert.equal('stdout' in cancelledResult, false);

    const expiring = broker.useRun({
      sessionId: 'session-a',
      name: 'cli_token',
      reason: 'Let approval expire',
      program: process.execPath,
      args: ['-e', 'console.log("SHOULD_NOT_RUN")'],
      cwd: process.cwd(),
      env: { CLI_TOKEN: 'cli_token' },
      timeoutMs: 5000,
    });
    const expiredResult = await expiring;
    assert.equal(expiredResult.status, 'expired');
    assert.equal(expiredResult.executed, false);
  } finally {
    broker.dispose();
  }

  const short = new SecureInputBroker({ leaseMs: 140, pendingMs: 200 });
  try {
    const seed = short.useRun({
      sessionId: 'session-a',
      name: 'short_lived',
      kind: 'text',
      reason: 'Seed a short-lived lease',
      program: process.execPath,
      args: ['-e', 'process.exit(0)'],
      cwd: process.cwd(),
      env: { SHORT_LIVED: 'short_lived' },
      timeoutMs: 5000,
    });
    const input = await nextPending(short, 'input');
    short.submit(input.id, 'short-lived-value', true);
    await seed;
    const leaseExpiry = new Date(short.status('session-a').secrets[0].expiresAt).getTime();
    const waiting = short.useRun({
      sessionId: 'session-a',
      name: 'short_lived',
      reason: 'Approval must not outlive its lease',
      program: process.execPath,
      args: ['-e', 'console.log("SHOULD_NOT_RUN")'],
      cwd: process.cwd(),
      env: { SHORT_LIVED: 'short_lived' },
      timeoutMs: 5000,
    });
    const approval = await nextPending(short, 'approval');
    assert.ok(approval.expiresAt <= leaseExpiry, 'approval expiry is capped by the earliest referenced lease');
    await wait(190);
    const result = await waiting;
    assert.equal(result.status, 'expired');
    assert.equal(result.executed, false);
    assert.equal('stdout' in result, false);
    assert.equal(short.pending().pending, null);
  } finally {
    short.dispose();
  }
});

test('private keys are written to owner-only temporary files for one send, redacted, and cleaned up', async () => {
  const broker = new SecureInputBroker();
  const key = '-----BEGIN TEST KEY-----\nfirst-secret-line\nsecond-secret-line\n-----END TEST KEY-----';
  try {
    const promise = broker.useRun({
      sessionId: 'session-a',
      name: 'deploy_key',
      kind: 'private_key',
      label: 'Deploy key',
      reason: 'Use the deploy key file once',
      program: process.execPath,
      args: [
        '-e',
        [
          'const fs = require("node:fs");',
          'const p = process.env.SSH_KEY_FILE;',
          'console.log("FILE=" + p);',
          'console.log("ARG=" + process.argv[1]);',
          'console.log("ARG2=" + process.argv[2]);',
          'console.log(fs.readFileSync(p, "utf8"));',
        ].join(' '),
        '${SSH_KEY_FILE}',
        '${NOT_A_FILE}',
      ],
      cwd: process.cwd(),
      files: { SSH_KEY_FILE: 'deploy_key' },
      timeoutMs: 5000,
    });
    const pending = await nextPending(broker, 'input');
    assert.equal(pending.action.type, 'run');
    assert.deepEqual(pending.action.command.files, [{ envName: 'SSH_KEY_FILE', secretName: 'deploy_key' }]);
    assert.ok(pending.action.command.args.includes('${SSH_KEY_FILE}'));
    assert.equal(JSON.stringify(pending).includes('first-secret-line'), false);
    broker.submit(pending.id, key, false);
    const result = await promise;
    assert.equal(result.status, 'completed');
    assert.equal(result.remembered, false);
    assert.equal(result.exitCode, 0);
    assert.equal(result.tempFileCleanup, 'removed');
    assert.equal(result.stdout.includes('first-secret-line'), false);
    assert.equal(result.stdout.includes('second-secret-line'), false);
    assert.ok(result.stdout.includes('[secret:deploy_key]'));
    assert.ok(result.stdout.includes('ARG2=${NOT_A_FILE}'));
    const fileLine = result.stdout.split('\n').find(line => line.startsWith('FILE='));
    const argLine = result.stdout.split('\n').find(line => line.startsWith('ARG='));
    assert.ok(fileLine && argLine);
    const filePath = fileLine.slice('FILE='.length);
    assert.equal(argLine, `ARG=${filePath}`);
    assert.match(filePath, /dsh-secure-input-/);
    assert.equal(fs.existsSync(filePath), false);
    assert.equal(fs.existsSync(filePath.slice(0, filePath.lastIndexOf('/'))), false);
    assert.deepEqual(broker.status('session-a').secrets, []);
  } finally {
    broker.dispose();
  }
});

test('one-time stdin is redacted and timeouts still delete the value', async () => {
  const broker = new SecureInputBroker();
  try {
    const stdinPromise = broker.useRun({
      sessionId: 'session-a',
      name: 'db_password',
      kind: 'password',
      reason: 'Read the password from stdin once',
      program: process.execPath,
      args: ['-e', 'let d="";process.stdin.on("data",c=>d+=c);process.stdin.on("end",()=>console.log("STDIN="+d))'],
      cwd: process.cwd(),
      stdin: 'db_password',
      timeoutMs: 5000,
    });
    const stdinPending = await nextPending(broker, 'input');
    assert.equal(stdinPending.action.command.stdin, 'db_password');
    broker.submit(stdinPending.id, 'stdin-secret-value-77', false);
    const stdinResult = await stdinPromise;
    assert.equal(stdinResult.exitCode, 0);
    assert.equal(stdinResult.remembered, false);
    assert.match(stdinResult.stdout, /STDIN=\[secret:db_password\]/);
    assert.equal(JSON.stringify(stdinResult).includes('stdin-secret-value-77'), false);
    assert.deepEqual(broker.status('session-a').secrets, []);

    const timeoutPromise = broker.useRun({
      sessionId: 'session-a',
      name: 'slow_password',
      kind: 'text',
      reason: 'Test timeout cleanup',
      program: process.execPath,
      args: ['-e', 'setInterval(() => {}, 1000)'],
      cwd: process.cwd(),
      env: { SLOW: 'slow_password' },
      timeoutMs: 1000,
    });
    const timeoutPending = await nextPending(broker, 'input');
    broker.submit(timeoutPending.id, 'slow-secret-value', false);
    const timeoutResult = await timeoutPromise;
    assert.equal(timeoutResult.status, 'completed');
    assert.equal(timeoutResult.outcome, 'timeout');
    assert.equal(JSON.stringify(timeoutResult).includes('slow-secret-value'), false);
    assert.deepEqual(broker.status('session-a').secrets, []);
  } finally {
    broker.dispose();
  }
});

test('run validation requires at least one secret, rejects reserved env names, and asks separately for multiple missing secrets', async () => {
  const broker = new SecureInputBroker();
  try {
    await assert.rejects(
      () => broker.useRun({ sessionId: 'session-a', program: process.execPath, cwd: process.cwd(), reason: 'No secret used' }),
      /Reference at least one secret/,
    );
    const missingTwo = broker.useRun({
      sessionId: 'session-a',
      name: 'first',
      kind: 'text',
      reason: 'Two missing secrets',
      program: process.execPath,
      cwd: process.cwd(),
      env: { FIRST: 'first', SECOND: 'second' },
    });
    await assert.rejects(() => missingTwo, /Only one new secret can be entered at a time/);
    const reserved = broker.useRun({
      sessionId: 'session-a',
      name: 'value',
      kind: 'text',
      reason: 'Reserved env',
      program: process.execPath,
      cwd: process.cwd(),
      env: { PATH: 'value' },
    });
    await assert.rejects(() => reserved, /reserved/);
    const duplicate = broker.useRun({
      sessionId: 'session-a',
      name: 'value',
      kind: 'text',
      reason: 'Duplicate env',
      program: process.execPath,
      cwd: process.cwd(),
      env: { X: 'value' },
      files: { X: 'value' },
    });
    await assert.rejects(() => duplicate, /listed twice/);
  } finally {
    broker.dispose();
  }
});
