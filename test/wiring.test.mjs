import test from 'node:test';
import assert from 'node:assert/strict';
import { apply, inject, name } from '../index.js';

function makeFakeContext() {
  const routes = new Map();
  const tools = new Map();
  const disposers = [];
  const ctx = {
    connection: {
      fetch: {
        register(route) {
          routes.set(route.path, route);
          return async () => { routes.delete(route.path); };
        },
      },
    },
    tools: {
      register(tool) {
        tools.set(tool.name, tool);
        return () => { tools.delete(tool.name); };
      },
    },
    effect(fn) {
      const disposer = fn();
      if (typeof disposer === 'function') disposers.push(disposer);
      return () => {};
    },
    get(service) {
      if (service === 'workingDirectory') return { get: () => process.cwd() };
      return undefined;
    },
  };
  return { ctx, routes, tools, disposers };
}

async function post(routes, routeName, body, rawBody) {
  const route = routes.get(`/api/secure-input/${routeName}`);
  assert.ok(route, `route ${routeName} registered`);
  assert.equal(route.methods.includes('POST'), true);
  const request = new Request(`http://127.0.0.1/api/secure-input/${routeName}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: rawBody ?? JSON.stringify(body ?? {}),
  });
  const response = await route.fetch(request);
  return { response, data: await response.json() };
}

test('bundle wiring: one dialog submits and executes a one-time run; remember enables approval-only reuse', async () => {
  const { ctx, routes, tools, disposers } = makeFakeContext();
  apply(ctx);
  assert.equal(name, 'secure-input');
  assert.deepEqual(inject, ['tools', 'connection']);
  assert.deepEqual([...routes.keys()].sort(), [
    '/api/secure-input/approve',
    '/api/secure-input/cancel',
    '/api/secure-input/pending',
    '/api/secure-input/submit',
  ]);
  const tool = tools.get('secure_input');
  assert.ok(tool);
  assert.deepEqual(tool.parameters.properties.action.enum, ['http', 'run', 'forget', 'status']);
  assert.equal('remember' in tool.parameters.properties, false, 'remembering is a user checkbox, not an agent parameter');
  assert.equal(typeof tool.output.render, 'function');

  const fixtureValue = 'wiring-test-secret-value-99';
  const controller = new AbortController();
  const exec = { agent: { session: { id: 'wire-session' } }, signal: controller.signal };
  const command = {
    program: process.execPath,
    args: ['-e', 'console.log("wire=" + process.env.WIRE_KEY)'],
    env: { WIRE_KEY: 'wire_key' },
    timeoutMs: 5000,
  };

  const first = tool.execute({
    action: 'run',
    name: 'wire_key',
    kind: 'api_key',
    label: 'Wire key',
    reason: 'Exercise one-time run wiring',
    ...command,
  }, exec);

  const queued = await post(routes, 'pending', {});
  assert.equal(queued.response.status, 200);
  assert.equal(queued.data.ok, true);
  const pending = queued.data.value.pending;
  assert.equal(pending.kind, 'input');
  assert.equal(pending.name, 'wire_key');
  assert.equal(pending.label, 'Wire key');
  assert.equal(pending.secretKind, 'api_key');
  assert.equal(pending.action.type, 'run');
  assert.deepEqual(pending.allowedOrigins, []);
  assert.equal(pending.requester, 'Session wire-ses');
  assert.equal(pending.queueLength, 1);
  assert.equal('sessionId' in pending, false);
  assert.equal(JSON.stringify(queued.data).includes(fixtureValue), false);
  assert.equal(queued.response.headers.get('cache-control'), 'no-store');
  assert.equal(queued.response.headers.get('x-content-type-options'), 'nosniff');

  const wrongRoute = await post(routes, 'approve', { requestId: pending.id });
  assert.equal(wrongRoute.response.status, 409);
  assert.equal(wrongRoute.data.ok, false);
  const missingRemember = await post(routes, 'submit', { requestId: pending.id, value: fixtureValue });
  assert.equal(missingRemember.response.status, 400);
  assert.equal(missingRemember.data.ok, false);
  assert.ok((await post(routes, 'pending', {})).data.value.pending, 'invalid submit leaves dialog pending');

  const submitted = await post(routes, 'submit', { requestId: pending.id, value: fixtureValue, remember: false });
  assert.equal(submitted.response.status, 200);
  assert.deepEqual(submitted.data.value, { accepted: true, remembered: false });
  assert.equal(JSON.stringify(submitted.data).includes(fixtureValue), false);
  const firstResult = await first;
  assert.equal(firstResult.status, 'completed');
  assert.equal(firstResult.executed, true);
  assert.equal(firstResult.remembered, false);
  assert.match(firstResult.stdout, /wire=\[secret:wire_key\]/);
  assert.equal(JSON.stringify(firstResult).includes(fixtureValue), false);
  assert.equal(tool.output.render({}, firstResult)[0].type, 'text');
  assert.equal(tool.output.render({}, firstResult)[0].text.includes(fixtureValue), false);
  assert.equal((await post(routes, 'pending', {})).data.value.pending, null);
  assert.deepEqual((await tool.execute({ action: 'status' }, exec)).secrets, []);

  const remembered = tool.execute({
    action: 'run',
    name: 'wire_key',
    kind: 'api_key',
    label: 'Wire key',
    reason: 'Remember this key for another run',
    ...command,
  }, exec);
  const rememberPending = (await post(routes, 'pending', {})).data.value.pending;
  assert.equal(rememberPending.kind, 'input');
  const rememberSubmit = await post(routes, 'submit', { requestId: rememberPending.id, value: fixtureValue, remember: true });
  assert.equal(rememberSubmit.response.status, 200);
  assert.equal(rememberSubmit.data.value.accepted, true);
  assert.equal(rememberSubmit.data.value.remembered, true);
  assert.equal(rememberSubmit.data.value.rememberSeconds, 600);
  assert.equal(JSON.stringify(rememberSubmit.data).includes(fixtureValue), false);
  const rememberedResult = await remembered;
  assert.equal(rememberedResult.status, 'completed');
  assert.equal(rememberedResult.remembered, true);
  assert.match(rememberedResult.stdout, /wire=\[secret:wire_key\]/);
  const status = await tool.execute({ action: 'status' }, exec);
  assert.equal(status.secrets.length, 1);
  assert.equal(status.secrets[0].name, 'wire_key');
  assert.equal(JSON.stringify(status).includes(fixtureValue), false);

  const reuse = tool.execute({
    action: 'run',
    name: 'wire_key',
    reason: 'Approve another command using the remembered key',
    program: process.execPath,
    args: ['-e', 'console.error("again=" + process.env.WIRE_KEY)'],
    cwd: process.cwd(),
    env: { WIRE_KEY: 'wire_key' },
    timeoutMs: 5000,
  }, exec);
  const approvalPending = (await post(routes, 'pending', {})).data.value.pending;
  assert.equal(approvalPending.kind, 'approval');
  assert.equal(approvalPending.requester, 'Session wire-ses');
  assert.equal(JSON.stringify(approvalPending).includes(fixtureValue), false);
  const approved = await post(routes, 'approve', { requestId: approvalPending.id });
  assert.equal(approved.response.status, 200);
  const reuseResult = await reuse;
  assert.equal(reuseResult.status, 'completed');
  assert.equal(reuseResult.remembered, true);
  assert.match(reuseResult.stderr, /again=\[secret:wire_key\]/);
  assert.equal(JSON.stringify(reuseResult).includes(fixtureValue), false);

  const forget = await tool.execute({ action: 'forget' }, exec);
  assert.deepEqual(forget.removed, ['wire_key']);
  assert.equal(forget.remaining, 0);
  await assert.rejects(() => tool.execute({ action: 'status' }, { signal: controller.signal }), /requires an active agent session/);
  await assert.rejects(() => tool.execute({ action: 'unknown' }, exec), /action must be/);

  const badJson = await post(routes, 'pending', null, '{');
  assert.equal(badJson.response.status, 400);
  assert.equal(badJson.data.ok, false);
  const tooLarge = await post(routes, 'submit', null, JSON.stringify({ requestId: 'x', value: 'x'.repeat(300 * 1024), remember: false }));
  assert.equal(tooLarge.response.status, 413);
  assert.equal(tooLarge.data.ok, false);

  for (const dispose of disposers) dispose();
  await assert.rejects(() => tool.execute({ action: 'status' }, exec), /shutting down/);
});
