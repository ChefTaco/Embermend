import { readFileSync, statSync } from 'node:fs';
import { z } from 'zod';
import { grantsSchema, OathweaveDirectory, roleScopesSchema, selfValidatingGrant, type AccountLookup, type RoleScopes } from '@hivemagnus/embermend-integrations';
import { grantAuthority, grantSubjectAuthority, oathweaveRoleAuthority, oathweaveSubjectAuthority, type Grants, type StoredAuthority, type SubjectAuthority } from './authority.js';
import { OathweaveError } from '@hivemagnus/hive-common/oathweave';
import { errorFields, logger } from './log.js';

/** The identity grants in force now. */
export type GrantSource = () => Grants;
/** How often a grants (or role scopes) file is checked for a change. */
export const GRANTS_FILE_CHECK_MS = 2000;

const parse = (text: string): Grants => {
  const grants = grantsSchema.parse(JSON.parse(text));
  // Such a grant still loads, so one entry cannot stop every other subject, but its
  // principal is refused at sign-in (SERVICE_CANNOT_VALIDATE_ITS_OWN_EVIDENCE).
  const refused = grants.filter(selfValidatingGrant).length;
  if (refused) logger.warn('grants.self_validating_service_grant', { grants: refused });
  return grants;
};

/** Seconds a file that no longer loads keeps its last valid value in force, unless set otherwise. */
export const DEFAULT_RELOAD_GRACE_SECONDS = 300;
/** Whether a reloaded file is loading, and since when it is not. */
export interface ReloadState {
  /** `grants` or `role_scopes`. */
  name: string;
  /** When the current run of failed reloads began (epoch milliseconds); null while the file loads. */
  failingSince: number | null;
  /** True once the grace period has passed: the old value is no longer used and requests are refused. */
  failedClosed: boolean;
}
export interface ReloadOptions { checkMs?: number; now?: () => number; graceMs?: number }
type Reloading<T> = (() => T) & { state: () => ReloadState };
const settled = <T>(name: string, value: T): Reloading<T> => Object.assign(() => value, { state: (): ReloadState => ({ name, failingSince: null, failedClosed: false }) });

/**
 * A JSON file re-read when it changes (checked at most every `checkMs`, on use). It must be valid
 * at startup. A later version that cannot be loaded (invalid, unreadable or missing, for example
 * one caught mid-write) is logged as `<event>.reload_failed`, and the last valid value stays in
 * force for the grace period only. If no valid file has replaced it by then, the value is no
 * longer used: reading it throws an `identity_unavailable` OathweaveError, which the API answers
 * with 503 and the worker treats as "check again later", so nothing is authorized by the stale
 * value and no stored work is failed by it. A valid file restores service at once.
 */
function reloadingFile<T>(path: string, read: (text: string) => T, event: string, fields: (value: T) => Record<string, number>, options: ReloadOptions): Reloading<T> {
  const checkMs = options.checkMs ?? GRANTS_FILE_CHECK_MS; const now = options.now ?? Date.now; const graceMs = options.graceMs ?? DEFAULT_RELOAD_GRACE_SECONDS * 1000;
  const version = (): string => { const stat = statSync(path); return `${stat.ino}:${stat.size}:${stat.mtimeMs}`; };
  let seen = version(); let value = read(readFileSync(path, 'utf8')); let checked = now();
  let failingSince: number | null = null; let closedLogged = false;
  const closed = (): boolean => failingSince !== null && now() - failingSince >= graceMs;
  const current = (): T => {
    if (closed()) {
      if (!closedLogged) { closedLogged = true; logger.error(`${event}.reload_failed_closed`, { failingForMs: now() - (failingSince ?? now()) }); }
      throw new OathweaveError('identity_unavailable');
    }
    return value;
  };
  const source = (): T => {
    if (now() - checked < checkMs) return current();
    checked = now();
    try {
      const latest = version(); if (latest === seen) return current();
      // `seen` moves only on success, so a version that failed is read again at the next check.
      const next = read(readFileSync(path, 'utf8')); seen = latest; value = next; failingSince = null; closedLogged = false;
      logger.info(`${event}.reloaded`, fields(next));
    } catch (error) {
      failingSince ??= now();
      logger.error(`${event}.reload_failed`, { ...errorFields(error), failingForMs: now() - failingSince, graceMs });
    }
    return current();
  };
  return Object.assign(source, { state: (): ReloadState => ({ name: event, failingSince, failedClosed: closed() }) });
}

/**
 * Grants from `EMBERMEND_IDENTITY_GRANTS_FILE`, re-read when the file changes (checked at most
 * every two seconds, on use), so onboarding or revoking a subject needs no restart. The file must
 * be valid at startup. A later version that cannot be loaded is logged as `grants.reload_failed`
 * and the last valid grants stay in force for the grace period (`graceMs`, five minutes unless
 * set); after that the grants are unavailable until a valid file replaces it (see reloadingFile).
 * A file being revoked must not keep its old grants for ever because the new version has a
 * mistake in it. Write the file atomically (write a temporary file, then rename it over the old one).
 */
export function fileGrants(path: string, options: ReloadOptions & { servicesOnly?: boolean } = {}): GrantSource & { state: () => ReloadState } {
  return reloadingFile(path, text => servicesOnly(parse(text), options.servicesOnly ?? false), 'grants', grants => ({ grants: grants.length }), options);
}

/** In Oathweave role mode operators come from Oathweave; a grants setting may hold only service grants. */
function servicesOnly(grants: Grants, required: boolean): Grants {
  if (required && grants.some(grant => grant.kind === 'operator')) throw new Error('OPERATOR_GRANTS_COME_FROM_OATHWEAVE_ROLES');
  return grants;
}

interface GrantEnv { EMBERMEND_IDENTITY_GRANTS?: string | undefined; EMBERMEND_IDENTITY_GRANTS_FILE?: string | undefined; EMBERMEND_AUTHORITY_RELOAD_GRACE_SECONDS?: string | undefined }
/** `EMBERMEND_AUTHORITY_RELOAD_GRACE_SECONDS`: 0 to 86400, default 300. */
export function reloadGraceMs(env: { EMBERMEND_AUTHORITY_RELOAD_GRACE_SECONDS?: string | undefined }): number {
  return z.coerce.number().int().min(0).max(86400).default(DEFAULT_RELOAD_GRACE_SECONDS).parse(env.EMBERMEND_AUTHORITY_RELOAD_GRACE_SECONDS || undefined) * 1000;
}

/** Grants from exactly one of `EMBERMEND_IDENTITY_GRANTS` (fixed) or `EMBERMEND_IDENTITY_GRANTS_FILE` (reloaded). */
export function grantsFromEnv(env: GrantEnv, options: { servicesOnly?: boolean; optional?: boolean } = {}): GrantSource & { state: () => ReloadState } {
  if (options.optional && !env.EMBERMEND_IDENTITY_GRANTS && !env.EMBERMEND_IDENTITY_GRANTS_FILE) return settled('grants', []);
  if (Boolean(env.EMBERMEND_IDENTITY_GRANTS) === Boolean(env.EMBERMEND_IDENTITY_GRANTS_FILE)) throw new Error('Configure exactly one of EMBERMEND_IDENTITY_GRANTS and EMBERMEND_IDENTITY_GRANTS_FILE');
  if (env.EMBERMEND_IDENTITY_GRANTS_FILE) return fileGrants(env.EMBERMEND_IDENTITY_GRANTS_FILE, { servicesOnly: options.servicesOnly ?? false, graceMs: reloadGraceMs(env) });
  return settled('grants', servicesOnly(parse(env.EMBERMEND_IDENTITY_GRANTS ?? ''), options.servicesOnly ?? false));
}

const roleEnvSchema = z.object({
  EMBERMEND_AUTHORITY_RELOAD_GRACE_SECONDS: z.string().optional(),
  EMBERMEND_OATHWEAVE_ROLE_SCOPES: z.string().min(1).optional(),
  EMBERMEND_OATHWEAVE_ROLE_SCOPES_FILE: z.string().min(1).optional(),
  EMBERMEND_OATHWEAVE_API_URL: z.url(),
  EMBERMEND_OATHWEAVE_TOKEN_URL: z.url(),
  EMBERMEND_OATHWEAVE_CLIENT_ID: z.string().min(1),
  EMBERMEND_OATHWEAVE_CLIENT_SECRET: z.string().min(32),
  EMBERMEND_OATHWEAVE_DIRECTORY_CACHE_MS: z.coerce.number().int().min(0).max(60000).default(5000),
});
export type AuthorityEnv = GrantEnv & { EMBERMEND_AUTHORITY_SOURCE?: string | undefined } & Partial<Record<keyof z.infer<typeof roleEnvSchema>, string | undefined>>;

/** Where operator authority comes from, and the checks built from it. */
export interface AuthorityConfig {
  source: 'grants' | 'oathweave';
  /** Grants in force now: every grant in `grants` mode, service grants only in `oathweave` mode. */
  grants: GrantSource;
  /** Set in `oathweave` mode: operator authority from Oathweave roles. */
  roles?: { lookup: AccountLookup; scopes: () => RoleScopes };
  /** The worker's check of stored authority. */
  storedAuthority: StoredAuthority;
  /** What a subject may do now; dispatch asks it about whoever authorized the plan. */
  subjectAuthority: SubjectAuthority;
  /** The state of each reloaded authority file (grants, role scopes), for readiness. */
  reloads: () => ReloadState[];
}

/** Role scopes from exactly one of `EMBERMEND_OATHWEAVE_ROLE_SCOPES` (fixed) or `EMBERMEND_OATHWEAVE_ROLE_SCOPES_FILE` (reloaded). */
export function roleScopesFromEnv(env: { EMBERMEND_OATHWEAVE_ROLE_SCOPES?: string | undefined; EMBERMEND_OATHWEAVE_ROLE_SCOPES_FILE?: string | undefined; EMBERMEND_AUTHORITY_RELOAD_GRACE_SECONDS?: string | undefined }, options: ReloadOptions = {}): (() => RoleScopes) & { state: () => ReloadState } {
  if (Boolean(env.EMBERMEND_OATHWEAVE_ROLE_SCOPES) === Boolean(env.EMBERMEND_OATHWEAVE_ROLE_SCOPES_FILE)) throw new Error('Configure exactly one of EMBERMEND_OATHWEAVE_ROLE_SCOPES and EMBERMEND_OATHWEAVE_ROLE_SCOPES_FILE');
  const read = (text: string): RoleScopes => roleScopesSchema.parse(JSON.parse(text));
  if (env.EMBERMEND_OATHWEAVE_ROLE_SCOPES_FILE) return reloadingFile(env.EMBERMEND_OATHWEAVE_ROLE_SCOPES_FILE, read, 'role_scopes', scopes => ({ roles: scopes.length }), { graceMs: reloadGraceMs(env), ...options });
  return settled('role_scopes', read(env.EMBERMEND_OATHWEAVE_ROLE_SCOPES ?? ''));
}

/**
 * `EMBERMEND_AUTHORITY_SOURCE`: `grants` (the default, unchanged behaviour) takes every subject's
 * authority from the grants setting. `oathweave` takes operator authority from Oathweave roles
 * and the role scopes mapping; the grants setting becomes optional and may hold only coordinator
 * and integration grants.
 */
export function authorityFromEnv(env: AuthorityEnv, lookup?: AccountLookup): AuthorityConfig {
  const source = z.enum(['grants', 'oathweave']).default('grants').parse(env.EMBERMEND_AUTHORITY_SOURCE || undefined);
  if (source === 'grants') {
    const grants = grantsFromEnv(env);
    return { source, grants, storedAuthority: grantAuthority(grants), subjectAuthority: grantSubjectAuthority(grants), reloads: () => [grants.state()] };
  }
  const settings = roleEnvSchema.parse(env);
  const scopes = roleScopesFromEnv(settings);
  const grants = grantsFromEnv(env, { servicesOnly: true, optional: true });
  const accounts = lookup ?? new OathweaveDirectory({ apiUrl: settings.EMBERMEND_OATHWEAVE_API_URL, tokenUrl: settings.EMBERMEND_OATHWEAVE_TOKEN_URL, clientId: settings.EMBERMEND_OATHWEAVE_CLIENT_ID, clientSecret: settings.EMBERMEND_OATHWEAVE_CLIENT_SECRET, cacheMs: settings.EMBERMEND_OATHWEAVE_DIRECTORY_CACHE_MS }).lookup;
  return { source, grants, roles: { lookup: accounts, scopes }, storedAuthority: oathweaveRoleAuthority(accounts, scopes, grants), subjectAuthority: oathweaveSubjectAuthority(accounts, scopes, grants), reloads: () => [grants.state(), scopes.state()] };
}
