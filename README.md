# AllPassy

AllPassy is a local-only password-vault prototype. It runs in a browser and stores the vault encrypted in that browser's local storage.

> **Prototype warning:** This app has not had an independent security audit. Do not store real credentials or identity documents in it. A lost master password cannot be recovered.

## Run locally

Requirements: Node.js and Bun.

```sh
node src/server.js
```

Open <http://127.0.0.1:4173/>. Set `PORT` to use another port. Stop the server with `Ctrl-C`.

The server binds to IPv4 loopback, serves static files only, and rejects unexpected `Host` headers. The browser app does not sync data to a server.

## Current features

- Create and unlock a vault with a master password.
- Store logins, secure notes, payment cards, identity records, SSNs, passports, and custom fields.
- Search and filter records, edit or delete records, and reveal masked secrets on demand.
- Export/import the app's own encrypted JSON backup. This is not a 1Password export importer.

The encrypted vault uses AES-GCM with a PBKDF2-SHA-256 derived key. Keep separate encrypted backups. Import replaces the current local vault only after password verification and validation.

## Tests

```sh
bun test tests/*.test.js
```

The tests cover encryption, wrong passwords, tampering, record validation/search, encrypted-backup parsing/round-trip, and the localhost server boundary.
