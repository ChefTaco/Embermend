import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { request as httpsRequest } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { Hono } from 'hono';
import { listen, loopbackHost, resolveListener } from '../services/runtime/src/listener.js';

const files = (available: Record<string, string>) => (path: string): Buffer => { const value = available[path]; if (value === undefined) throw new Error('ENOENT'); return Buffer.from(value); };

test('the API listens on loopback unless told otherwise, and says when plain HTTP leaves loopback', () => {
  assert.deepEqual(resolveListener({}), { hostname: '127.0.0.1', tls: null, cleartextBeyondLoopback: false });
  for (const bind of ['127.0.0.1', '127.0.0.53', 'localhost', '::1']) assert.equal(resolveListener({ EMBERMEND_BIND: bind }).cleartextBeyondLoopback, false, bind);
  // An explicit address beyond loopback is the opt-in a suite installation uses behind its ingress.
  for (const bind of ['0.0.0.0', '192.0.2.10', '::', 'embermend.example.com']) assert.deepEqual(resolveListener({ EMBERMEND_BIND: bind }), { hostname: bind, tls: null, cleartextBeyondLoopback: true }, bind);
  assert.equal(loopbackHost('127.0.0.1.example.com'), false);
});

test('a certificate and key are configured together and must be readable', () => {
  const read = files({ '/run/tls/tls.crt': 'fixture-certificate', '/run/tls/tls.key': 'fixture-key' });
  assert.throws(() => resolveListener({ EMBERMEND_TLS_CERT_FILE: '/run/tls/tls.crt' }, read), /configured together/);
  assert.throws(() => resolveListener({ EMBERMEND_TLS_KEY_FILE: '/run/tls/tls.key' }, read), /configured together/);
  assert.throws(() => resolveListener({ EMBERMEND_TLS_CERT_FILE: '/run/tls/missing.crt', EMBERMEND_TLS_KEY_FILE: '/run/tls/tls.key' }, read), /cannot be read/);
  const tls = resolveListener({ EMBERMEND_BIND: '0.0.0.0', EMBERMEND_TLS_CERT_FILE: '/run/tls/tls.crt', EMBERMEND_TLS_KEY_FILE: '/run/tls/tls.key' }, read);
  assert.equal(tls.hostname, '0.0.0.0'); assert.equal(tls.cleartextBeyondLoopback, false); assert.equal(tls.tls?.cert.toString(), 'fixture-certificate');
});

test('with a certificate the API answers over TLS and refuses plain HTTP', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'embermend-listener-')); t.after(() => rm(dir, { recursive: true, force: true }));
  const cert = join(dir, 'tls.crt'); const key = join(dir, 'tls.key');
  try { execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1', '-subj', '/CN=embermend.example.com', '-addext', 'subjectAltName=DNS:embermend.example.com', '-keyout', key, '-out', cert], { stdio: 'ignore' }); }
  catch { t.skip('openssl is not available to make a fixture certificate'); return; }
  const listener = resolveListener({ EMBERMEND_TLS_CERT_FILE: cert, EMBERMEND_TLS_KEY_FILE: key });
  const app = new Hono(); app.get('/health/live', c => c.json({ status: 'alive' }));
  const port = await new Promise<number>(resolve => { const server = listen(app.fetch, listener, 0, (info: AddressInfo) => resolve(info.port)); t.after(() => { server.close(); }); });
  const body = await new Promise<string>((resolve, reject) => {
    const call = httpsRequest({ host: '127.0.0.1', port, path: '/health/live', ca: listener.tls?.cert, servername: 'embermend.example.com' }, response => { let text = ''; response.setEncoding('utf8'); response.on('data', (part: string) => { text += part; }); response.on('end', () => resolve(text)); });
    call.on('error', reject); call.end();
  });
  assert.deepEqual(JSON.parse(body), { status: 'alive' });
  await assert.rejects(fetch(`http://127.0.0.1:${port}/health/live`, { signal: AbortSignal.timeout(3000) }));
});
