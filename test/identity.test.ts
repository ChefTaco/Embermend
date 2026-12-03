import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPair, exportJWK, SignJWT, createLocalJWKSet } from 'jose';
import { isOathweaveError } from '@hivemagnus/hive-common/oathweave';
import { identityProviderUnavailable, oathweaveAuthenticator, ResourceTokenProvider, selfValidatingGrant } from '@hivemagnus/embermend-integrations';
import { scope } from './fixtures.js';

test('Oathweave users and machine identities have separate non-escalating authority', async () => {
  const pair = await generateKeyPair('RS256'); const publicKey = await exportJWK(pair.publicKey); publicKey.kid = 'fixture-key'; const keys = createLocalJWKSet({ keys: [publicKey] });
  let live = true;
  const request: typeof fetch = async () => Response.json(live ? { sub: 'fixture-user' } : { error: 'revoked' }, { status: live ? 200 : 401 });
  const auth = oathweaveAuthenticator({ issuer: 'https://identity.example.com', jwksUrl: 'https://identity.example.com/jwks', userinfoUrl: 'https://identity.example.com/userinfo', grants: [{ subject: 'fixture-user', kind: 'operator', permissions: ['read', 'approve'], scope }, { subject: 'fixture-coordinator', kind: 'coordinator', permissions: ['read', 'execute'], scope }] }, { keys, request });
  const sign = async (subject: string, extra: Record<string, unknown>, lifetime = 300) => new SignJWT({ permissions: ['embermend:read', 'embermend:approve', 'embermend:execute'], ...extra }).setProtectedHeader({ alg: 'RS256', kid: 'fixture-key' }).setIssuer('https://identity.example.com').setAudience('embermend').setSubject(subject).setJti('fixture-token-id').setIssuedAt().setExpirationTime(Math.floor(Date.now() / 1000) + lifetime).sign(pair.privateKey);
  const user = await sign('fixture-user', { actorType: 'USER', sessionId: 'fixture-session', clientId: 'hivexui-embermend', roles: [] });
  assert.equal((await auth(user)).permissions.has('approve'), true);
  live = false; await assert.rejects(auth(user), (error: unknown) => isOathweaveError(error) && error.reason === 'session_inactive' && !identityProviderUnavailable(error));
  const machine = await sign('fixture-coordinator', { actorType: 'SERVICE_ACCOUNT', token_type: 'access', clientId: 'fixture-coordinator' });
  const actor = await auth(machine); assert.equal(actor.kind, 'coordinator'); assert.equal(actor.permissions.has('approve'), false);
  await assert.rejects(auth(await sign('fixture-coordinator', { actorType: 'SERVICE_ACCOUNT', token_type: 'access', clientId: 'fixture-coordinator', sessionId: 'forged-session' })));
  await assert.rejects(auth(await sign('fixture-coordinator', { actorType: 'SERVICE_ACCOUNT', token_type: 'access', clientId: 'fixture-coordinator' }, 3600)), (error: unknown) => isOathweaveError(error) && error.reason === 'invalid_lifetime');
});
test('a service that can ingest evidence cannot also propose, explain or execute plans, whatever its grant is called', async () => {
  const pair = await generateKeyPair('RS256'); const publicKey = await exportJWK(pair.publicKey); publicKey.kid = 'fixture-key'; const keys = createLocalJWKSet({ keys: [publicKey] });
  const request: typeof fetch = async () => Response.json({ sub: 'fixture-user' });
  const issuer = 'https://identity.example.com';
  const sign = async (subject: string, asked: string[], user = false) => new SignJWT({ permissions: asked.map(permission => `embermend:${permission}`), ...(user ? { actorType: 'USER', sessionId: 'fixture-session', clientId: 'hivexui-embermend', roles: [] } : { actorType: 'SERVICE_ACCOUNT', token_type: 'access', clientId: subject }) }).setProtectedHeader({ alg: 'RS256', kid: 'fixture-key' }).setIssuer(issuer).setAudience('embermend').setSubject(subject).setJti('fixture-token-id').setIssuedAt().setExpirationTime('5m').sign(pair.privateKey);
  const service = (subject: string, kind: 'coordinator' | 'integration', permissions: Array<'read' | 'evidence' | 'ingest' | 'propose' | 'execute' | 'publish-explanation' | 'assess' | 'prepare'>) => ({ subject, kind, permissions, scope });
  const auth = oathweaveAuthenticator({ issuer, jwksUrl: `${issuer}/jwks`, userinfoUrl: `${issuer}/userinfo`, grants: [
    // The grants a standard suite installation writes.
    { subject: 'fixture-user', kind: 'operator', permissions: ['read', 'evidence', 'assess', 'prepare', 'propose', 'publish-explanation', 'ingest', 'policy'], scope },
    service('embermend-coordinator', 'coordinator', ['read', 'evidence', 'assess', 'prepare', 'propose', 'publish-explanation']),
    service('embermend-verifier', 'integration', ['read', 'evidence', 'ingest']),
    // Called an integration, yet able to author plans and to supply the evidence for them.
    service('fixture-proposing-ingester', 'integration', ['read', 'ingest', 'propose']),
    service('fixture-executing-ingester', 'integration', ['read', 'ingest', 'execute']),
    service('fixture-explaining-ingester', 'integration', ['read', 'ingest', 'publish-explanation']),
  ] }, { keys, request });
  for (const subject of ['fixture-proposing-ingester', 'fixture-executing-ingester', 'fixture-explaining-ingester']) {
    // Refused whatever one token asks for: two narrow tokens would otherwise add up to both roles.
    for (const asked of [['read', 'ingest'], ['read', 'propose', 'execute', 'publish-explanation'], ['read']]) await assert.rejects(auth(await sign(subject, asked)), /SERVICE_CANNOT_VALIDATE_ITS_OWN_EVIDENCE/, subject);
  }
  assert.deepEqual([...(await auth(await sign('embermend-coordinator', ['read', 'propose', 'publish-explanation']))).permissions].sort(), ['propose', 'publish-explanation', 'read']);
  assert.deepEqual([...(await auth(await sign('embermend-verifier', ['read', 'evidence', 'ingest']))).permissions].sort(), ['evidence', 'ingest', 'read']);
  // An operator is a person and may hold both.
  const operatorActor = await auth(await sign('fixture-user', ['read', 'ingest', 'propose'], true)); assert.equal(operatorActor.kind, 'operator'); assert.equal(operatorActor.permissions.has('ingest') && operatorActor.permissions.has('propose'), true);
  assert.equal(selfValidatingGrant({ kind: 'operator', permissions: ['ingest', 'propose'] }), false); assert.equal(selfValidatingGrant({ kind: 'integration', permissions: ['ingest', 'read'] }), false); assert.equal(selfValidatingGrant({ kind: 'coordinator', permissions: ['ingest', 'execute'] }), true);
});
test('a coordinator grant cannot carry the operator-only jobs:recover permission', async () => {
  const pair = await generateKeyPair('RS256'); const publicKey = await exportJWK(pair.publicKey); publicKey.kid = 'fixture-key'; const keys = createLocalJWKSet({ keys: [publicKey] });
  const request: typeof fetch = async () => Response.json({ sub: 'fixture-user' });
  const auth = oathweaveAuthenticator({ issuer: 'https://identity.example.com', jwksUrl: 'https://identity.example.com/jwks', userinfoUrl: 'https://identity.example.com/userinfo', grants: [{ subject: 'fixture-user', kind: 'operator', permissions: ['read', 'jobs:recover'], scope }, { subject: 'fixture-coordinator', kind: 'coordinator', permissions: ['read', 'jobs:recover'], scope }] }, { keys, request });
  const sign = async (subject: string, extra: Record<string, unknown>) => new SignJWT({ permissions: ['embermend:read', 'embermend:jobs:recover'], ...extra }).setProtectedHeader({ alg: 'RS256', kid: 'fixture-key' }).setIssuer('https://identity.example.com').setAudience('embermend').setSubject(subject).setJti('fixture-token-id').setIssuedAt().setExpirationTime(Math.floor(Date.now() / 1000) + 300).sign(pair.privateKey);
  const operator = await auth(await sign('fixture-user', { actorType: 'USER', sessionId: 'fixture-session', clientId: 'hivexui-embermend', roles: [] }));
  assert.equal(operator.kind, 'operator'); assert.equal(operator.permissions.has('jobs:recover'), true);
  await assert.rejects(auth(await sign('fixture-coordinator', { actorType: 'SERVICE_ACCOUNT', token_type: 'access', clientId: 'fixture-coordinator' })), /NON_OPERATOR_AUTHORITY_ESCALATION/);
});
test('service token refresh is shared and cannot silently use an unscoped fallback', async () => {
  let calls = 0; const request: typeof fetch = async (_url, init) => { calls++; assert.ok(String(init?.body).includes('client_credentials')); return Response.json({ access_token: 'fixture-resource-token', expires_in: 300, token_type: 'Bearer' }); };
  const provider = new ResourceTokenProvider({ tokenUrl: 'https://identity.example.com/token', clientId: 'fixture-client', clientSecret: 'fixture-client-secret', scope: 'embermend:read' }, request);
  const tokens = await Promise.all([provider.token(), provider.token()]); assert.equal(calls, 1); assert.deepEqual(tokens, ['fixture-resource-token', 'fixture-resource-token']);
});
test('an audit collector service account is granted embermend:audit:read only when its token carries it', async () => {
  const pair = await generateKeyPair('RS256'); const publicKey = await exportJWK(pair.publicKey); publicKey.kid = 'fixture-key'; const keys = createLocalJWKSet({ keys: [publicKey] });
  const auth = oathweaveAuthenticator({ issuer: 'https://identity.example.com', jwksUrl: 'https://identity.example.com/jwks', userinfoUrl: 'https://identity.example.com/userinfo', grants: [{ subject: 'fixture-collector', kind: 'integration', permissions: ['audit:read'], scope }] }, { keys });
  const sign = async (permissions: string[]) => new SignJWT({ permissions, actorType: 'SERVICE_ACCOUNT', token_type: 'access', clientId: 'fixture-collector' }).setProtectedHeader({ alg: 'RS256', kid: 'fixture-key' }).setIssuer('https://identity.example.com').setAudience('embermend').setSubject('fixture-collector').setJti('fixture-audit-jti').setIssuedAt().setExpirationTime('5m').sign(pair.privateKey);
  const actor = await auth(await sign(['embermend:audit:read']));
  assert.equal(actor.kind, 'integration'); assert.deepEqual([...actor.permissions], ['audit:read']);
  assert.deepEqual([...(await auth(await sign(['embermend:read']))).permissions], []);
});
