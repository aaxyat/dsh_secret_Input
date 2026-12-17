import path from 'node:path';
import { BrokerError, SecureInputBroker } from './lib/broker.js';

export const name = 'secure-input';
export const inject = ['tools', 'connection'];

const API_BASE = '/api/secure-input';
const ROUTE_BODY_LIMIT = 32 * 1024;
const SUBMIT_BODY_LIMIT = 256 * 1024;

function jsonResponse(value, status = 200) {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'pragma': 'no-cache',
      'x-content-type-options': 'nosniff',
    },
  });
}

async function readJsonBody(request, maxBytes) {
  const declared = Number(request.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new BrokerError('Request body is too large', 413, 'too_large');
  }
  const text = await request.text();
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new BrokerError('Request body is too large', 413, 'too_large');
  }
  if (text.trim() === '') return {};
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new BrokerError('Request body must be valid JSON');
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new BrokerError('Request body must be a JSON object');
  }
  return parsed;
}

function registerRoute(ctx, routeName, bodyLimit, handler) {
  ctx.connection.fetch.register({
    path: `${API_BASE}/${routeName}`,
    methods: ['POST'],
    requestBody: 'buffered',
    async fetch(request) {
      try {
        const body = await readJsonBody(request, bodyLimit);
        const value = await handler(body, request.signal);
        return jsonResponse({ ok: true, value });
      } catch (error) {
        if (error instanceof BrokerError) {
          return jsonResponse({ ok: false, error: error.message, code: error.code }, error.statusCode);
        }
        return jsonResponse({ ok: false, error: 'Secure input request failed' }, 500);
      }
    },
  });
}

function sessionIdOf(exec) {
  const sessionId = exec?.agent?.session?.id;
  if (typeof sessionId !== 'string' || sessionId === '') {
    throw new Error('secure_input requires an active agent session');
  }
  return sessionId;
}

function requesterLabel(ctx, sessionId) {
  try {
    const agent = ctx.get('agents')?.get?.(sessionId);
    const session = agent?.session;
    const title = ctx.get('sessionTitle')?.get?.(session);
    if (typeof title === 'string' && title.trim() !== '') return title.trim().slice(0, 120);
  } catch {
    // Fall back to a short Session identifier when title lookup is unavailable.
  }
  return `Session ${sessionId.slice(0, 8)}`;
}

const parameters = {
  type: 'object',
  properties: {
    action: {
      type: 'string',
      enum: ['http', 'run', 'forget', 'status'],
      description: 'http: ask for a secret if needed, then send it once as an HTTP header to an approved origin. run: ask for a secret if needed, then run one command with it after approval. forget: drop remembered secrets. status: list remembered names and expiry only.',
    },
    name: {
      type: 'string',
      description: 'Secret identifier: letter or underscore, then letters, digits or underscores; max 64 characters. Required for http and run; optional for forget.',
    },
    kind: {
      type: 'string',
      enum: ['api_key', 'password', 'private_key', 'text'],
      description: 'Kind of value to ask for when it is not remembered yet.',
    },
    label: {
      type: 'string',
      description: 'Short human-readable label for the dialog when asking for a new secret.',
    },
    reason: {
      type: 'string',
      description: 'Why the user should provide or approve this secret; shown in the dialog. Never put a secret in this text. Required when the user is asked.',
    },
    allowedOrigins: {
      type: 'array',
      items: { type: 'string' },
      description: 'http: origins the user is asked to allow if they tick “Remember for 10 minutes”. Defaults to the target URL origin. Must include the target origin. Plain HTTP is allowed only for loopback.',
    },
    url: {
      type: 'string',
      description: 'http: absolute target URL.',
    },
    method: {
      type: 'string',
      enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'],
      description: 'http: HTTP method; default GET.',
    },
    header: {
      type: 'string',
      description: 'http: header that receives the secret; default Authorization.',
    },
    prefix: {
      type: 'string',
      description: 'http: literal placed before the secret in the header value, such as "Bearer ".',
    },
    headers: {
      type: 'object',
      additionalProperties: { type: 'string' },
      description: 'http: optional non-secret request headers.',
    },
    body: {
      type: 'string',
      description: 'http: optional request body. Never put a secret here; inject it only through the plugin.',
    },
    timeoutMs: {
      type: 'integer',
      description: 'http: request timeout 1000-120000 ms; default 30000. run: command timeout 1000-600000 ms; default 120000.',
    },
    program: {
      type: 'string',
      description: 'run: executable name on PATH or absolute path; executed directly without a shell.',
    },
    args: {
      type: 'array',
      items: { type: 'string' },
      description: 'run: arguments to program. Never place a secret here. For files mappings, write ${ENV_NAME} to receive the temporary secret-file path.',
    },
    cwd: {
      type: 'string',
      description: 'run: optional working directory; default is the session working directory.',
    },
    env: {
      type: 'object',
      additionalProperties: { type: 'string' },
      description: 'run: mapping of environment-variable name to secret name.',
    },
    files: {
      type: 'object',
      additionalProperties: { type: 'string' },
      description: 'run: mapping of environment-variable name to secret name. Each secret is written to an owner-only temporary file for the run; its path is placed in that environment variable and ${ENV_NAME} argument placeholders. Deletion is attempted afterwards.',
    },
    stdin: {
      type: 'string',
      description: 'run: secret name to pipe to the command on stdin.',
    },
  },
  required: ['action'],
  additionalProperties: false,
};

function toolOutputSchema() {
  return {
    schema: { type: 'object', additionalProperties: true },
    render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }],
  };
}

export function apply(ctx) {
  const broker = new SecureInputBroker();
  ctx.effect(() => () => broker.dispose(), 'secure-input: zeroize leases and pending requests');

  registerRoute(ctx, 'pending', ROUTE_BODY_LIMIT, () => {
    const state = broker.pending();
    if (state.pending) {
      const { sessionId, ...publicPending } = state.pending;
      state.pending = { ...publicPending, requester: requesterLabel(ctx, sessionId) };
    }
    return state;
  });
  registerRoute(ctx, 'submit', SUBMIT_BODY_LIMIT, body => broker.submit(body.requestId, body.value, body.remember));
  registerRoute(ctx, 'cancel', ROUTE_BODY_LIMIT, body => broker.cancel(body.requestId));
  registerRoute(ctx, 'approve', ROUTE_BODY_LIMIT, body => broker.approve(body.requestId));

  ctx.tools.register({
    name: 'secure_input',
    description: 'Use a sensitive value (API key, password, private key) without seeing it. By default the user enters it in a masked dialog, the Host performs the requested action once, and the value is deleted from Host memory immediately. A checkbox in the dialog lets the user opt into remembering it for 10 minutes; remembered values live only in Host memory for this Session and can then be reused by http/run without re-entering, though each command using a remembered value still needs approval. http sends the value as a header only to allowed origins and never follows redirects, returning a redacted bounded response. run executes one program directly without a shell with the value in env/files/stdin, returning redacted bounded output. forget drops remembered leases; status lists names and expiry only. Never ask the user to type a secret in chat or put one in arguments or reason. If the user cancels or a value is not remembered, explain what is blocked; do not loop.',
    parameters,
    output: toolOutputSchema(),
    async execute(args, exec) {
      if (args === null || typeof args !== 'object' || Array.isArray(args)) {
        throw new Error('secure_input arguments must be an object');
      }
      const sessionId = sessionIdOf(exec);
      try {
        switch (args.action) {
          case 'http':
            return await broker.useHttp({
              sessionId,
              name: args.name,
              kind: args.kind,
              label: args.label,
              reason: args.reason,
              allowedOrigins: args.allowedOrigins,
              url: args.url,
              method: args.method,
              header: args.header,
              prefix: args.prefix,
              headers: args.headers,
              body: args.body,
              timeoutMs: args.timeoutMs,
              signal: exec.signal,
            });
          case 'run': {
            let cwd = args.cwd;
            let baseCwd = process.cwd();
            try {
              const workingDirectory = ctx.get('workingDirectory');
              const resolved = workingDirectory?.get?.(exec.agent.session);
              if (typeof resolved === 'string' && resolved !== '') baseCwd = resolved;
            } catch {
              // Fall back to the Host working directory when session cwd is unavailable.
            }
            if (cwd === undefined || cwd === null || cwd === '') {
              cwd = baseCwd;
            } else if (typeof cwd !== 'string') {
              throw new BrokerError('cwd must be a string');
            } else if (!path.isAbsolute(cwd)) {
              cwd = path.resolve(baseCwd, cwd);
            }
            return await broker.useRun({
              sessionId,
              name: args.name,
              kind: args.kind,
              label: args.label,
              reason: args.reason,
              program: args.program,
              args: args.args,
              cwd,
              env: args.env,
              files: args.files,
              stdin: args.stdin,
              timeoutMs: args.timeoutMs,
              signal: exec.signal,
            });
          }
          case 'forget':
            return broker.forget(sessionId, args.name);
          case 'status':
            return broker.status(sessionId);
          default:
            throw new BrokerError('action must be http, run, forget or status');
        }
      } catch (error) {
        if (error instanceof BrokerError) throw new Error(error.message);
        throw error;
      }
    },
  });
}

export { LEASE_MS, MAX_SECRET_CHARS } from './lib/broker.js';
