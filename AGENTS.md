# AllPassy agent notes

## Scope and safety

AllPassy is a local-only vault prototype, not an audited password manager. Do not import real 1Password data or store real secrets for testing. Use synthetic fixtures only. Do not access the user's installed 1Password vault, credentials, or account.

## Project shape

- `src/server.js` serves `public/` over loopback. Keep it static-only; reject non-loopback hosts and non-read methods.
- `public/app.js` owns the browser UI and local storage orchestration.
- `public/src/vault.js` owns crypto, record validation, search, and the app's encrypted JSON backup format.
- `tests/` contains Bun tests.

There is no package manifest or build step. The server uses Node built-ins; the tests use Bun.

## Change and verification rules

- Keep persisted vault records encrypted. Never add plaintext persistence, telemetry, sync, or credential logging.
- Validate imported data completely before replacing existing storage. Keep import failure non-destructive.
- Preserve unknown/custom fields during record edits and category changes.
- Add deterministic regression tests for new parser, validation, or encryption behavior.
- Run `bun test tests/*.test.js` and `node --check` on changed JavaScript files before handoff.
- For UI changes, verify the real browser flow and responsive layout, not only static markup.
