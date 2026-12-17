# Secure input

A local DSH bundle that lets an agent use a password, API key, private key or other sensitive text without seeing the value.

## Usage

The bundle contributes one model tool, `secure_input`, and a compact masked DSH dialog. The dialog opens only when the agent asks for a secret that is not already remembered for this Session.

**Default: send once.** The agent states the action it wants (`http` or `run`). The dialog shows a short action preview with a canned reason and requester label; full details (URL/header/origins or command/cwd/timeout/exposures) sit behind a **Details** disclosure. The user enters the value and clicks **Send once** or **Run once**. The Host performs the action, returns a redacted bounded result to the agent, and immediately overwrites the value from Host memory.

**Optional: remember for 10 minutes.** The dialog has an unchecked **Remember for 10 minutes** checkbox. If checked, the value is kept in a zeroable Host-memory `Buffer`, scoped to the requesting Session, for 10 minutes from submission. Later `http` calls for that Session reuse it without a dialog only for HTTP origins approved when it was entered. Later `run` calls reuse it without re-entering the value, but every command still opens a compact approval dialog.

The tool actions are:

- `action: "http"` — if the secret is not remembered yet, opens the input dialog and sends it once as an HTTP header to `url` (origin must be listed in `allowedOrigins`, which defaults to the URL origin). If remembered and the origin was approved, performs the request immediately. Redirects are not followed. Only status, content type, redacted `Location` and a bounded, redacted response body are returned.
- `action: "run"` — executes one executable directly without a shell. The value can be supplied through an environment variable (`env`), an owner-only temporary file (`files`, referenced as `${ENV_NAME}` in args) or standard input (`stdin`). If the secret is not remembered yet, the input dialog itself is the approval; otherwise a compact approval dialog shows the exact command, cwd, timeout and secret exposures. Approval is for one run only and gives that process access to the value, so it can save or transmit it. Stdout and stderr are bounded and exact literal secret values are replaced with `[secret:NAME]`; encoded output is not detected.
- `action: "forget"` — drops one named remembered secret or all remembered secrets for the Session.
- `action: "status"` — lists remembered names, kinds, allowed origins and expiry; never values.

## Remembering and cleanup

- One-time values are not stored as leases. The Host holds the submitted buffer only for the in-flight action and overwrites it in a `finally` path, including when the HTTP call or command fails, is cancelled, or times out.
- The 10-minute lease starts at submission. Using it does not extend it. It expires automatically and its buffer is overwritten with zeros.
- Leases are scoped to the requesting Session only. Another Session or subagent must ask separately.
- Re-entering a remembered name replaces the old lease and zeroes the old buffer; cancelling a pending dialog does not clear leases that were already remembered.
- A command using a remembered value still needs approval. The approval dialog's expiry is capped at the earliest referenced lease expiry, and approving revalidates every referenced lease.
- `forget`, plugin unload and shutdown zero remembered buffers and cancel pending dialogs. There is no disk, credential-record, browser-storage or session-log persistence by the plugin.

## Transient copies and the security boundary

The plugin protects against accidental exposure to the model:

- the value is never a tool argument, tool result, chat prompt, session event, config value or file in the repository;
- the dialog masks standard inputs and uses `-webkit-text-security: disc` for multiline private-key input; it stays open until the user submits or cancels;
- remembering is opt-in per dialog and off by default;
- HTTP injection is limited to origins the user saw in the dialog; plain HTTP is allowed only for loopback;
- command output and HTTP response bodies are redacted for exact literal values and size-capped;
- request bodies, response bodies and secrets are not logged by the plugin.

Transient copies are unavoidable and are not covered by the "deleted from Host memory" default forever:

- the renderer holds the typed value in component state until submission (and clears it on close/error);
- the value passes through request JSON strings and Host parsing;
- an approved process receives the value through env, stdin or a temporary file and can encode, copy or transmit it; output masking is only a safety net for exact literals.

Temporary files are created in a private `0700` directory with mode `0600`. The plugin attempts to delete the directory after the command settles and reports `tempFileCleanup` (`removed` or `failed`). A command can copy the file first, and a Host crash can leave it behind.

This is **not** an OS-level boundary against a malicious same-user process. DSH shell tools run as the same OS user as the Host. A hostile or prompt-injected agent could attempt to read files, tamper with plugin source in this repository, or ask the user to approve an exfiltrating command. JavaScript strings in renderer/Host/child processes cannot be guaranteed to be overwritten. The Host process and its memory are trusted. There is no Touch ID/user-presence gate or OS keychain isolation; a true hard boundary would need an out-of-process helper or separate OS account/VM. There is no human-facing settings panel for browsing/revoking remembered leases yet; the agent can call `forget`, or disabling the plugin clears them.

## Development

Run the host-side tests with the system Node.js:

```sh
cd harness/plugins/secure-input
node --test --test-timeout=15000 test/*.test.mjs
```

The plugin uses only Node.js built-ins and the React runtime provided by DSH's Client module loader. There is no build step and no third-party dependency.
