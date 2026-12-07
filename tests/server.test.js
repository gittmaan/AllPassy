import { afterEach, describe, expect, test } from 'bun:test';
import { createLocalServer } from '../src/server.js';
import { request } from 'node:http';

let server;
async function startServer() {
  server = createLocalServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return 'http://127.0.0.1:' + server.address().port;
}
afterEach(async () => { if (server?.listening) await new Promise((resolve) => server.close(resolve)); });

describe('local server', () => {
  test('criterion 1: serves the unlock screen on loopback with a restrictive CSP', async () => {
    const response = await fetch(await startServer());
    const html = await response.text();
    expect(response.status).toBe(200);
    expect(html).toContain('AllPassy');
    expect(response.headers.get('content-security-policy')).toContain("default-src 'self'");
    expect(response.headers.get('cache-control')).toBe('no-store');
  });

  test('rejects mutating methods and prevents traversal outside public files', async () => {
    const origin = await startServer();
    expect((await fetch(origin, { method: 'POST' })).status).toBe(405);
    const url = new URL(origin);
    const response = await new Promise((resolve, reject) => {
      const req = request({ hostname: url.hostname, port: url.port, path: '/..%2f..%2fetc/passwd' }, resolve);
      req.on('error', reject);
      req.end();
    });
    expect(response.statusCode).toBe(404);
  });
  test('rejects unexpected Host headers to prevent rebinding origins', async () => {
    const url = new URL(await startServer());
    const response = await new Promise((resolve, reject) => {
      const req = request({ hostname: url.hostname, port: url.port, path: '/', headers: { Host: 'attacker.example' } }, resolve);
      req.on('error', reject);
      req.end();
    });
    expect(response.statusCode).toBe(403);
  });
});
