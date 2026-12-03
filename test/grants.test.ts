import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileGrants, grantsFromEnv, reloadGraceMs } from '../services/runtime/src/grants.js';
import { grantAuthority, grantSubjectAuthority } from '../services/runtime/src/authority.js';
import { identityProviderUnavailable } from '@hivemagnus/embermend-integrations';
import { operator, scope } from './fixtures.js';

const grant = (permissions: string[]) => ({ subject: operator.id, kind: 'operator', permissions, scope });

test('a grants file is reloaded on change, so revocation needs no restart, and a bad version keeps the last valid grants', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'embermend-grants-')); t.after(() => rm(dir, { recursive: true, force: true }));
  const path = join(dir, 'grants.json');
  // Atomic replacement, as documented: write a temporary file and rename it.
  const write = async (value: unknown) => { await writeFile(`${path}.tmp`, typeof value === 'string' ? value : JSON.stringify(value)); await rename(`${path}.tmp`, path); };
  await write([grant(['read', 'assess'])]);
  let clock = 0; const grants = fileGrants(path, { checkMs: 1000, now: () => clock });
  const authority = grantAuthority(grants);
  assert.equal(authority(operator).allowed, true);
  await write([]);
  assert.equal(authority(operator).allowed, true, 'checked at most once per interval');
  clock += 1000; const revoked = authority(operator);
  assert.equal(revoked.allowed, false); assert.equal(!revoked.allowed && revoked.reason, 'ACTOR_GRANT_REVOKED');
  await write([grant(['read'])]); clock += 1000; assert.deepEqual(grants().map(item => item.permissions), [['read']]);
  const writes = t.mock.method(process.stderr, 'write', () => true);
  try { await write('{ not json'); clock += 1000; assert.deepEqual(grants().map(item => item.permissions), [['read']]); await write([{ subject: 'x' }]); clock += 1000; assert.equal(grants().length, 1); }
  finally { writes.mock.restore(); }
  assert.ok(writes.mock.calls.some(call => String(call.arguments[0]).includes('grants.reload_failed')));
  await write([grant(['read', 'evidence'])]); clock += 1000; assert.deepEqual(grants().map(item => item.permissions), [['read', 'evidence']]);
  await assert.rejects(async () => { await write('[{"subject":1}]'); fileGrants(path); }, 'an invalid file at startup is refused');
});

test('a grants file that stops loading keeps its last valid grants for the grace period only', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'embermend-grants-')); t.after(() => rm(dir, { recursive: true, force: true }));
  const path = join(dir, 'grants.json');
  const write = async (value: unknown) => { await writeFile(`${path}.tmp`, typeof value === 'string' ? value : JSON.stringify(value)); await rename(`${path}.tmp`, path); };
  await write([grant(['read', 'approve'])]);
  let clock = 0; const grants = fileGrants(path, { checkMs: 1000, now: () => clock, graceMs: 60000 });
  const authority = grantAuthority(grants); const subject = grantSubjectAuthority(grants);
  assert.deepEqual(grants.state(), { name: 'grants', failingSince: null, failedClosed: false });
  const writes = t.mock.method(process.stderr, 'write', () => true);
  try {
    // The operator meant to remove the grant, and the new file has a mistake in it.
    await write('[{ "subject": "fixture-operator", '); clock += 1000;
    assert.equal(authority(operator).allowed, true, 'the last valid grants hold during the grace period');
    assert.deepEqual(grants.state(), { name: 'grants', failingSince: 1000, failedClosed: false });
    clock += 58000; assert.equal(grants().length, 1);
    // After the grace period the old grants authorize nothing, and nothing is revoked either:
    // callers see an outage (API 503, worker retry) until a valid file arrives.
    clock += 2000;
    for (const read of [() => grants(), () => authority(operator), () => subject(operator.id)]) assert.throws(read, (error: unknown) => identityProviderUnavailable(error));
    assert.deepEqual(grants.state(), { name: 'grants', failingSince: 1000, failedClosed: true });
    clock += 3600000; assert.throws(() => grants(), (error: unknown) => identityProviderUnavailable(error));
    // A missing file is treated the same way.
    await rm(path); clock += 1000; assert.throws(() => grants(), (error: unknown) => identityProviderUnavailable(error));
  } finally { writes.mock.restore(); }
  const logged = writes.mock.calls.map(call => String(call.arguments[0]));
  assert.equal(logged.filter(line => line.includes('grants.reload_failed_closed')).length, 1);
  // A valid file restores service at once, here with the grant removed as intended.
  await write([]); clock += 1000; assert.deepEqual(grants(), []); assert.equal(authority(operator).allowed, false);
  assert.deepEqual(grants.state(), { name: 'grants', failingSince: null, failedClosed: false });
  // With no grace period a file that does not load is refused at the next check.
  await write([grant(['read'])]); const strict = fileGrants(path, { checkMs: 1000, now: () => clock, graceMs: 0 });
  const quiet = t.mock.method(process.stderr, 'write', () => true);
  try { await write('{'); clock += 1000; assert.throws(() => strict(), (error: unknown) => identityProviderUnavailable(error)); } finally { quiet.mock.restore(); }
});

test('the reload grace period is a bounded number of seconds, five minutes unless set', () => {
  assert.equal(reloadGraceMs({}), 300000); assert.equal(reloadGraceMs({ EMBERMEND_AUTHORITY_RELOAD_GRACE_SECONDS: '' }), 300000);
  assert.equal(reloadGraceMs({ EMBERMEND_AUTHORITY_RELOAD_GRACE_SECONDS: '0' }), 0); assert.equal(reloadGraceMs({ EMBERMEND_AUTHORITY_RELOAD_GRACE_SECONDS: '86400' }), 86400000);
  for (const value of ['-1', '86401', 'soon', '1.5']) assert.throws(() => reloadGraceMs({ EMBERMEND_AUTHORITY_RELOAD_GRACE_SECONDS: value }));
  // A fixed setting never reloads, so it never fails.
  assert.deepEqual(grantsFromEnv({ EMBERMEND_IDENTITY_GRANTS: '[]' }).state(), { name: 'grants', failingSince: null, failedClosed: false });
});

test('exactly one grants setting is accepted', () => {
  assert.throws(() => grantsFromEnv({}), /exactly one/);
  assert.throws(() => grantsFromEnv({ EMBERMEND_IDENTITY_GRANTS: '[]', EMBERMEND_IDENTITY_GRANTS_FILE: '/nonexistent' }), /exactly one/);
  assert.deepEqual(grantsFromEnv({ EMBERMEND_IDENTITY_GRANTS: JSON.stringify([grant(['read'])]) })().length, 1);
});
