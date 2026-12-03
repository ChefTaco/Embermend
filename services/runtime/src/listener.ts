import { readFileSync } from 'node:fs';
import { createServer as createTlsServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { serve, type ServerType } from '@hono/node-server';

/**
 * How the API listens. It serves TLS, or it stays on loopback:
 *
 * - `EMBERMEND_TLS_CERT_FILE` and `EMBERMEND_TLS_KEY_FILE` (set together) make it serve HTTPS
 *   on `EMBERMEND_BIND`.
 * - Without them it serves plain HTTP on `EMBERMEND_BIND`, which is `127.0.0.1` unless set.
 * - Plain HTTP beyond loopback happens only when `EMBERMEND_BIND` names such an address
 *   explicitly. A Hive suite does this on purpose: its ingress reaches the API over a private
 *   container network. The API then logs `api.cleartext_listener` at startup, because every
 *   request carries a bearer token and the network is all that protects it.
 */
export interface Listener {
  hostname: string;
  tls: { cert: Buffer; key: Buffer } | null;
  /** Plain HTTP on an address that is not loopback. */
  cleartextBeyondLoopback: boolean;
}
export interface ListenerEnv { EMBERMEND_BIND?: string | undefined; EMBERMEND_TLS_CERT_FILE?: string | undefined; EMBERMEND_TLS_KEY_FILE?: string | undefined }

export function loopbackHost(hostname: string): boolean {
  const host = hostname.trim().toLowerCase();
  return host === 'localhost' || host === '::1' || /^127(?:\.\d{1,3}){3}$/.test(host);
}

export function resolveListener(env: ListenerEnv, read: (path: string) => Buffer = path => readFileSync(path)): Listener {
  const hostname = env.EMBERMEND_BIND?.trim() || '127.0.0.1';
  const certFile = env.EMBERMEND_TLS_CERT_FILE?.trim(); const keyFile = env.EMBERMEND_TLS_KEY_FILE?.trim();
  if (Boolean(certFile) !== Boolean(keyFile)) throw new Error('EMBERMEND_TLS_CERT_FILE and EMBERMEND_TLS_KEY_FILE must be configured together');
  if (certFile && keyFile) {
    let cert: Buffer; let key: Buffer;
    try { cert = read(certFile); key = read(keyFile); } catch { throw new Error('The configured TLS certificate or key cannot be read'); }
    return { hostname, tls: { cert, key }, cleartextBeyondLoopback: false };
  }
  return { hostname, tls: null, cleartextBeyondLoopback: !loopbackHost(hostname) };
}

/** Start the API on the resolved listener. */
export function listen(fetch: Parameters<typeof serve>[0]['fetch'], listener: Listener, port: number, listening?: (info: AddressInfo) => void): ServerType {
  return listener.tls
    ? serve({ fetch, hostname: listener.hostname, port, createServer: createTlsServer, serverOptions: { cert: listener.tls.cert, key: listener.tls.key, minVersion: 'TLSv1.2' } }, listening)
    : serve({ fetch, hostname: listener.hostname, port }, listening);
}
