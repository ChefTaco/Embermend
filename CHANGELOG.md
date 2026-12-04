# Changelog

## [Unreleased]

## [0.8.1] - 2026-12-04

The additive occurrence paging index is managed by the Embermend migrator. A Hive suite upgrade into this release requires `--allow-migrations`. The older API keeps its full-list response.

- Read finding occurrences in bounded batches. Findings can return a 50-occurrence preview with a cursor, and the occurrence endpoint pages the rest under the same scope checks.

## [0.8.0] - 2026-12-03

Security release: authority is checked again at dispatch, an operator's approval is usable for at most 72 hours (`EMBERMEND_APPROVAL_MAX_HOURS`), a grants file that stops loading fails closed after a grace period (`EMBERMEND_AUTHORITY_RELOAD_GRACE_SECONDS`), a service cannot validate its own work, and one vulnerability assessment result creates a bounded number of findings. The API can also serve TLS itself. Adds migration `20261203000000_ingesting_actor` (suite upgrades need `--allow-migrations`); read the upgrade notes before upgrading.

### Added

- The API can serve TLS itself. With `EMBERMEND_TLS_CERT_FILE` and `EMBERMEND_TLS_KEY_FILE` (set together) it serves HTTPS on `EMBERMEND_BIND`, and the container health check probes it over TLS. Without them nothing changes: plain HTTP on `EMBERMEND_BIND`, `127.0.0.1` unless set. When `EMBERMEND_BIND` puts plain HTTP on an address beyond loopback, as a Hive suite does behind its ingress, the API now logs `api.cleartext_listener` at startup. See [API listener](docs/OPERATIONS.md#api-listener).

### Security

- An authorization is honoured only while whoever gave it still holds that authority. Before, an approval kept working after the approving operator's grant was removed or narrowed: dispatch checked the stored approval, never the approver. Now every dispatch (Magnus actions, repository changes, merges and artifact publication) reads the current grant, or in Oathweave role mode the current Oathweave account and roles, of the operator who approved the plan (`approve` over the plan's scope) or of whoever applied the standing policy (`execute` over it). Without it the action is refused with `AUTHORIZER_AUTHORITY_REVOKED` before anything reaches Magnus; a new approval by a current operator lets the plan continue. If the identity provider cannot be read, the action is refused with `AUTHORIZER_AUTHORITY_UNAVAILABLE` and a campaign goes back to the queue.
- An operator's approval is usable for at most 72 hours. Before, it lasted as long as the decision asked, up to the plan's expiry, which has no upper bound. The new `EMBERMEND_APPROVAL_MAX_HOURS` (1 to 8760, default 72) sets the limit: a new approval is stored with an expiry no later than that, the operation sent to Magnus expires with it, and an approval stored by an earlier release stops being usable once it is older than the limit. Approvals younger than the limit are unaffected. A standing policy authorization still ends with its policy.
- A running campaign checks its actor again before each further action. The worker checked the job's stored actor against current grants only when it claimed the job, so a campaign already running continued to its last action after the grant was removed. It now stops at the next action boundary (`ACTOR_GRANT_REVOKED`, `ACTOR_KIND_CHANGED` or `ACTOR_SCOPE_REVOKED`, audit `job.authority-revoked` with the number of completed actions), and goes back to the queue when the identity provider cannot be read.
- A grants file that stops loading no longer keeps its old grants in force without limit. When a changed `EMBERMEND_IDENTITY_GRANTS_FILE` (or `EMBERMEND_OATHWEAVE_ROLE_SCOPES_FILE`) could not be loaded, the last valid version stayed in force until a valid file replaced it, including a grant the new file was meant to remove. It now stays in force for a grace period, `EMBERMEND_AUTHORITY_RELOAD_GRACE_SECONDS` (0 to 86400, default 300). During it `/health/ready` reports `degraded` with the check `authority-reload` down. After it the old value is no longer used: the API answers `503 IDENTITY_PROVIDER_UNAVAILABLE`, `/health/ready` answers 503 with the check `authority` down, and the worker puts jobs back in the queue instead of running or failing them, until a valid file is in place (log `grants.reload_failed_closed`). A missing or unreadable file counts as one that does not load. See [operations](docs/OPERATIONS.md).
- A service cannot validate its own work, whatever its grant is called. The rule that a coordinator may not ingest evidence looked only at the grant's `kind`, so a grant called `integration` could hold `ingest` and `propose` or `execute` together, and the `source` label and `independent` flag that the gates read are written by the sender. Now a coordinator or integration whose grant holds `ingest` together with `propose`, `execute` or `publish-explanation` is refused at sign-in (`SERVICE_CANNOT_VALIDATE_ITS_OWN_EVIDENCE`); the grants file still loads and logs `grants.self_validating_service_grant`. Embermend records the authenticated actor that ingested each evidence and verification record (migration `20261203000000_ingesting_actor`, two nullable columns on `Evidence` and `Verification`). At dispatch, a verification or its evidence that the executing service ingested itself is refused with `VERIFICATION_NOT_INDEPENDENT_OF_EXECUTOR`; recovery, build and publication evidence the executor ingested itself does not count; and an owner-settlement review must have been ingested by an operator. Operators may still hold both, and the grants a suite installation writes (`embermend-coordinator`, `embermend-verifier`, the audit collector) are unaffected.
- One vulnerability assessment result creates a bounded number of findings. The result is written by the scanned host, and every advisory and package in it became a finding and every CVE a threat-feed lookup, without limit. One result now keeps at most 2000 advisories, 100 packages and 100 CVEs for each advisory and 2000 findings in all, most severe first, and looks up at most 1000 CVEs. A result that was cut is recorded with `partial` coverage and failures named `vulnerability-result-limit:…`, the job result carries the dropped counts under `limited`, and the worker logs `vulnerabilities.result_limited`. Results within the limits are stored as before.
- `@hivemagnus/hive-common` 0.12.1 (from 0.7.0) in the API and worker and in `@hivemagnus/embermend-integrations`. The identity provider's key set (`OATHWEAVE_JWKS_URL`) is read with a 256 KiB limit and checked to be a key set before it is used. Before, whatever answered at that address could make the API read a body of any size while verifying a token. A larger or malformed answer counts as an identity outage: `503 IDENTITY_PROVIDER_UNAVAILABLE` with `Retry-After: 1`. Two changes come with the releases in between: log lines and the text in audit export records mask a `name=value` or `name: value` pair whose name ends in a secret word (`NODE_TOKEN=…`, `db_password: …`), and a token whose `act` (delegation) claim is malformed is refused with 401; Oathweave never issues one. No setting changes. hive-common's Node.js, `jose` and `hono` requirements are the same as in 0.7.0, so the published packages ask nothing new of their consumers.

### Upgrade notes

- Approvals: an approval given more than 72 hours ago stops working at the upgrade, and a plan whose window opens more than 72 hours after its approval needs approving again closer to the time. To keep longer approvals, set `EMBERMEND_APPROVAL_MAX_HOURS` to the same value on the API and the worker before upgrading. The `plan.approve` audit entry now records the stored expiry.
- Grants file: keep replacing it atomically (write a temporary file, then rename it). A file that stays invalid, unreadable or missing for five minutes now stops the API and the worker from authorizing anything until it is fixed; watch `/health/ready` or the `grants.reload_failed` log. Set `EMBERMEND_AUTHORITY_RELOAD_GRACE_SECONDS` on both processes for a longer or shorter period.
- Migration `20261203000000_ingesting_actor` adds `ingestedBy` and `ingestedByKind` to `Evidence` and `Verification` (nullable; existing rows are not rewritten and are judged by the earlier rules). Run the image's `migrate` command before starting the new API and worker; a suite upgrade needs `--allow-migrations`. Rolling back to 0.7.2 needs no schema change: the earlier release ignores the new columns, but its exact-history check refuses a database with the extra migration, so restore the pre-upgrade backup to roll back.
- Service grants: check `EMBERMEND_IDENTITY_GRANTS` (or the grants file) for a coordinator or integration that holds `ingest` together with `propose`, `execute` or `publish-explanation`. Its requests are refused after the upgrade; split it into two subjects first.
- A plan approved by an operator who has since lost `approve` over its scope (grant removed or narrowed, or the Oathweave role removed) no longer dispatches; have a current operator approve it again.

## [0.7.2] - 2026-12-02

Rebuild patch: the images carry OpenSSL 4.0.4. Runtime code is unchanged from 0.7.1. No migration.

### Security

- Security: OpenSSL 4.0.4 in the image (CVE-2026-107494, CVE-2026-124709). No behaviour change. The `embermend` and `embermend-scanner` images build on the shared runtime image `hive-node-runtime` 26.13.1-2, which requires `openssl-4.0`, `openssl-4.0-libssl` and `openssl-4.0-libcrypto` 4.0.4-r0 or later (0.7.1 carried 4.0.3-r8).

### Upgrade notes

- Nothing to do: the API, worker and scanner behave exactly as in 0.7.1. Rolling back to 0.7.1 is safe, but brings back the flagged OpenSSL packages.

## [0.7.1] - 2026-12-01

Security patch: the images and the package lock carry cross-spawn 7.1.2. Runtime code is unchanged from 0.7.0. No migration.

### Security

- cross-spawn, a production dependency through `prisma` (`@prisma/dev` > `foreground-child`), is locked at 7.1.2 instead of 7.0.6, fixing [GHSA-ghv9-86vm-4v8m](https://github.com/advisories/GHSA-ghv9-86vm-4v8m) (command injection when spawning batch files on Windows). Only Windows is affected, so the Linux images were not exploitable, but the 0.7.0 images (`embermend` and `embermend-scanner`, both in `/app/node_modules`) and package lock carried the advisory, which image scans that block HIGH and CRITICAL findings flag.

### Upgrade notes

- Nothing to do: the API, worker and scanner behave exactly as in 0.7.0. Rolling back to 0.7.0 is safe, but brings back the flagged package; the 0.7.0 rollback notes below still apply to earlier releases.

## [0.7.0] - 2026-11-29

Adds the operator-only `jobs:recover` permission, the Ardent `embermend_job_reconcile` tool and `GET /api/v1/schedules`, and writes `execution.reconciled` audit rows only when an observation changes something. No migration; read the upgrade notes before rolling back to 0.6.1 or earlier.

### Added

- A narrower operator-only permission, `jobs:recover` (Oathweave `embermend:jobs:recover`), for reconciling an unknown job: `POST /api/v1/jobs/{id}/reconcile` and the observation it queues now accept it as well as `recover`. It allows only observing the original work: it cannot authorize or dispatch a recovery action and does not release an unreserved provider operation, which still need `recover`. Like `approve`, `policy`, `exception` and `recover`, a coordinator or integration grant carrying it is refused at sign-in (`NON_OPERATOR_AUTHORITY_ESCALATION`). Covered by unit and PostgreSQL integration tests.
- Ardent plugin tool `embermend_job_reconcile`, which asks Embermend to reconcile an unknown job and returns the observation job's ID. It is offered only in `direct` tasks, never to peer agents or scheduled runs, and it needs an operator credential (an operator's `EMBERMEND_TOKEN`); with the coordinator's OAuth client credentials it refuses before sending anything, with code `OPERATOR_RECOVERY_REQUIRED` and effect `none`.
- `GET /api/v1/schedules` lists the schedules in the caller's scope, so HiveXUI can show and edit recurring work. It returns one cursor page (`{ data, nextCursor }`, `schedulePageSchema`) by ascending ID, with `limit` (1 to 200, default 50), `after`, and the filters `kind` and `enabled` (`scheduleFilterSchema`). It needs `read`. Each item is in the shape `POST /api/v1/schedules` takes, without the stored actor. Covered by a PostgreSQL integration test and the OpenAPI document.

### Changed

- `npm run verify` (and so CI) fails when a document names a version that is no longer current
  (`npm run check:doc-versions`): Embermend image tags, the Ardent release the plugin pins, the
  Magnus minimum written into `compatibility.json`, links into a Hive suite release, and
  "Hive X.Y.Z pins …" claims, which name no version because the signed suite release manifest is
  their only source. `CHANGELOG.md` is exempt.
- The README and implementation status no longer claim that Hive 3.14.3 pins Embermend 0.3.4,
  and the suite setup guide link follows the Hive repository instead of the 3.14.3 tag.
- CI checks that every workflow uses actions by commit SHA with a version comment (the HiveCommon
  `hive-devtools` Actions pin check); the required `Verify` check now includes it.
- The reconcile route refuses a coordinator or integration with `OPERATOR_AUTHORITY_REQUIRED` (403) before checking its permissions; it used to answer `SCOPE_OR_PERMISSION_DENIED` (also 403). Operators are unaffected.
- Reconciling an execution writes the `execution.reconciled` audit row only when the observed state or ownership release changes. Before, every observation wrote one, including the once-a-second observations of a campaign waiting on an unknown Magnus receipt and each `GET /api/v1/operations/{id}`. So the audit export, Hive events and Cindertrace got a new unknown-effect record every time. The execution row is still updated on every observation.

### Upgrade notes

- Nothing to do: operators holding `recover` reconcile jobs exactly as before. To let someone reconcile jobs without `recover`, give their Oathweave role `embermend:jobs:recover` (Oathweave roles mode) or add `jobs:recover` to their operator grant, and list it in the browser client's policy if they should use it from HiveXUI.
- No migration, but rolling back to 0.6.1 or earlier needs two steps first. Earlier releases parse permissions strictly, so they do not know `jobs:recover`:
  - A grants file (`EMBERMEND_IDENTITY_GRANTS` or `EMBERMEND_IDENTITY_GRANTS_FILE`) that lists `jobs:recover` anywhere fails to parse as a whole, which refuses every grant in it. Remove `jobs:recover` from the grants before starting an earlier image.
  - Jobs, schedules and queued schedule deliveries store their actor's permissions. One stored for an operator who holds `jobs:recover` (for example a reconciliation requested with it) fails to parse on an earlier worker. Before rolling back, let those jobs finish or settle them, and disable or recreate those schedules without the permission.
  - Oathweave roles carrying `embermend:jobs:recover` are ignored by earlier releases and need no change.

### Fixed

- The pre-push hook also skips commits the push target already has when the remote branch
  exists, so a branch rebased onto, or merged with, a main that holds an already-published
  flagged commit can be pushed. New commits in the push are still checked. Repository tooling
  only; nothing to do when upgrading.
- The private-data check (`scripts/check-private-data.sh`) fails closed. A commit-message input
  large enough to fill a pipe, such as a new branch's whole history at pre-push, passed even when
  it named a private term: `grep -q` exited early and the resulting SIGPIPE read as "no match". An
  unreadable denylist, message file or staged file, or an invalid pattern, now stops the check
  (exit 2) instead of passing.
- The pre-push hook checks outgoing commits only: a new branch is compared with the push target's
  remote-tracking branches, so a commit that removes an already-published term can be pushed
  without bypassing the hooks. Outgoing patches are reviewed by their added lines only.
- The private-data check also checks commit-message lines that start with `#` (git keeps them with
  `-m`), lists files NUL-separated so non-ASCII names are checked, validates each `.private-terms`
  line as a pattern of its own, strips carriage returns from it, exits 2 when it is a directory or
  a dangling link, and reports an unreadable file without its name. The pre-push hook counts only
  the push target's tracking branches as published; a push to a URL rather than a configured
  remote checks the whole history. Its patch review reads plain text (`--no-color --text`), so
  color settings and `-diff` attributes no longer hide added lines.
- `scripts/privacy-fail-closed.test.sh` (run in CI) covers 50 MB messages, 3000-commit pushes and
  a removal-only push with a test-only term. Repository tooling only; nothing to do when upgrading.

## [0.6.1] - 2026-11-26

Fixes npm publication in the release workflow; the first release whose packages the workflow publishes to npm. Runtime code is unchanged from 0.6.0.

### Fixed

- The release workflow's `npm` job passed each tarball to `npm publish` as a relative path (`release-assets/<file>.tgz`), which npm reads as a GitHub `owner/repo` shorthand, so it tried to clone a repository and failed. The 0.6.0 images and GitHub release were published, but its npm packages were not. The script now passes absolute paths, covered by `test/publish-npm.test.ts`.

### Upgrade notes

- Use 0.6.1 rather than 0.6.0: the images carry the same runtime code, and `@hivemagnus/embermend-contracts`, `-integrations` and `-ardent-plugin` 0.6.1 are on npm with provenance (0.6.0 is only on the GitHub release).
- Upgrading from 0.5.0, the 0.6.0 notes below apply: nothing changes until an operator sets `EMBERMEND_AUTHORITY_SOURCE=oathweave`; no migration, so suite upgrades do not need `--allow-migrations`, and rolling back to 0.6.0 or 0.5.0 is safe (restore the operator grants first if you switched to Oathweave roles).

## [0.6.0] - 2026-11-26

Adds opt-in Oathweave role-derived operator authority (`EMBERMEND_AUTHORITY_SOURCE=oathweave`) and turns on npm publishing in the release workflow. No migration; nothing changes until an operator opts in.

### Added

- Operator authority can come from Oathweave roles instead of a second grant store. With `EMBERMEND_AUTHORITY_SOURCE=oathweave`, an operator holds Embermend permission `p` while one of its Oathweave roles (direct or through a group) carries `embermend:p` (and its token carries it too), and its scope is the union of its roles' scopes in a small role-to-scope mapping (`EMBERMEND_OATHWEAVE_ROLE_SCOPES` or the hot-reloaded `EMBERMEND_OATHWEAVE_ROLE_SCOPES_FILE`). Embermend reads the account's current roles through a read-only Oathweave machine client (`iam:users:read`, `iam:groups:read`) on every request and before the worker runs a queued job or scheduled delivery, with a 5-second cache (`EMBERMEND_OATHWEAVE_DIRECTORY_CACHE_MS`). Removing the role, group membership or account in Oathweave refuses the next request and stops stored work (`ACTOR_GRANT_REVOKED` or `ACTOR_SCOPE_REVOKED`, as with grants); an Oathweave outage is a `503` for requests and a retry (`worker.authority_unavailable`) for the worker, never a revocation. Coordinators and integrations keep their grants, which become optional and may not include operators in this mode. Setup in `docs/OPERATIONS.md`. Covered by unit and PostgreSQL integration tests against a fake Oathweave admin API; not yet exercised against a live Oathweave installation.

### Changed

- Dependabot now opens one grouped weekly pull request (group `hivemagnus`) for `@hivemagnus/*` package updates, so suite package bumps arrive together. Repository configuration only; nothing to do when upgrading.

### Security

- The repository privacy check (`scripts/check-private-data.sh`) now reports a finding as `path:line: rule` and never prints the matching text or the line around it, so a failing check cannot copy a private term into a public CI log. A path that itself contains a private term is shown as `(path redacted)`. Exit codes are unchanged, and `scripts/privacy-output.test.sh` (run in CI) plants fake values and checks they stay out of the output. Repository tooling only; nothing to do when upgrading.

### Upgrade notes

- Nothing changes until an operator opts in: `EMBERMEND_AUTHORITY_SOURCE` defaults to `grants`, and `EMBERMEND_IDENTITY_GRANTS` / `EMBERMEND_IDENTITY_GRANTS_FILE` work exactly as before. No migration.
- To switch, create the Oathweave machine client and roles, write the role-to-scope mapping, remove the operator entries from the grants setting and set the new settings on both the API and the worker (steps in `docs/OPERATIONS.md`). Stored jobs and schedules keep running only where the operator's roles still cover their scope and permissions. To roll back (or before running an earlier release), put the operator grants back and unset `EMBERMEND_AUTHORITY_SOURCE`.
- The `grants.reloaded` log keeps its `grants` count; a role scopes file logs `role_scopes.reloaded` and `role_scopes.reload_failed`. Both processes log `authority.source` at startup.
- No migration: suite upgrades from 0.5.0 do not need `--allow-migrations`, and 0.5.0 images run against the same database if you roll back (with the operator grants restored as above).
- npm publishing is on, but the 0.6.0 `npm` job failed (see 0.6.1): `@hivemagnus/embermend-contracts`, `-integrations` and `-ardent-plugin` 0.6.0 are only on the GitHub release, not on npm.

## [0.5.0] - 2026-11-26

Adds migration `20261126000000_list_paging` (suite upgrades need `--allow-migrations`), new worker and grants settings, cursor paging and a `503` for identity-provider outages; read the upgrade notes.

- The worker no longer stalls on one unreadable stored record. A queued schedule occurrence whose payload no longer parses (for example a stored actor permission retired by an upgrade) is marked `failed` with a `schedule.delivery-invalid` audit row, and later occurrences are still delivered; it used to fail every delivery pass. During maintenance such a schedule is disabled (`schedule.disabled-invalid`) and an exception with unreadable data still expires, instead of failing the whole pass and dropping to the 30-second backoff.
- `@hivemagnus/hive-common` 0.7.0. The suite audit export is built with its `/audit` module: every record is validated strictly against the shared HiveAuditRecord v1 rules, and a row that cannot form a valid record is skipped (logged as `audit_export_rows_dropped`) while the cursor moves past it, instead of failing the page with a 500 and stalling the collector. Cursors keep their `{ t, i }` form, so a collector's saved cursor stays valid.
- Grants can change without a restart: `EMBERMEND_IDENTITY_GRANTS_FILE` names a JSON grants file (the same format as `EMBERMEND_IDENTITY_GRANTS`, which stays supported; configure exactly one). The API and worker check it for changes at most every two seconds, so onboarding, narrowing or revoking an operator, collector or coordinator applies to new requests, queued jobs and scheduled deliveries within seconds (`grants.reloaded`). An invalid replacement is logged as `grants.reload_failed` and the last valid grants stay in force.
- The suite audit export carries what Cindertrace needs to correlate Embermend with host evidence: finding records (`finding.observed`, `finding.recurred`) have the finding's `severity`, `kind`, `priority` and occurrence subject in `details`, finding and execution records name the Magnus node (`subject.nodeId`) of the host or workload host involved, and an execution reported or reconciled as `unknown` is exported with outcome `failure`, like a failed one. Findings recorded before this release have no severity details.
- Ardent plugin: a refused request reports Embermend's error code (`SCOPE_OR_PERMISSION_DENIED`, `PLAN_CHANGED`, `TARGET_NOT_ELIGIBLE`, ...) as the tool result's code, with the message `EMBERMEND_HTTP_<status>_<code>`, instead of a generic `EMBERMEND_HTTP_<status>_INSPECT_AUTHORITATIVE_STATE`; response text is never passed on, and a 401 drops the cached resource token. New tools: `embermend_recommendations` (paged timeline of plans with their status, publications, jobs and executions), `embermend_readiness` (assessment and dispatch readiness with blockers), `embermend_assess_vulnerabilities` and `embermend_job_cancel`.
- The release workflow can publish `@hivemagnus/embermend-contracts`, `-integrations` and `-ardent-plugin` to npm with provenance through trusted publishing, from the same attested tarballs as the GitHub release. It is off until the owner sets up trusted publishing and the `EMBERMEND_NPM_PUBLISH` repository variable (steps in `docs/RELEASING.md`), and it requires approval on a protected `npm-publish` environment.
- List endpoints filter by scope inside the database query. `GET /api/v1/findings`, `/entities`, `/relationships`, `/profile-assignments`, `/exceptions` and `/builds` used to read the first 1000 (or 2000) rows of the installation and drop out-of-scope rows afterwards, so a narrowly scoped operator could get an incomplete list. `findings()` no longer runs one occurrence query per finding, and occurrence visibility reads subjects and evidence in batches.
- The recommendations timeline (`GET /api/v1/recommendations`, also in `/api/v1/export`) is ordered by each plan's last change, newest first. It used to return an arbitrary 200 plans that could omit the newest. Its campaign jobs, publications, executions and campaigns are read once per page instead of several queries per plan.
- Cursor pagination for those seven list endpoints: with `?limit=` (1-200, default 50) or `?after=<cursor>` the response is a `{ data, nextCursor }` page, like `/api/v1/hive/events`. Without either parameter the legacy array is returned, as before, with an `x-next-cursor` header when the list was cut at its legacy bound (200 recommendations, 2000 relationships, 1000 of the rest). An invalid query or cursor is `400 INVALID_LIST_QUERY` or `400 INVALID_LIST_CURSOR`. Findings and recommendations page newest first, the other lists by ID.
- An identity-provider outage is no longer a 401. When Oathweave's JWKS or userinfo endpoint cannot be reached or answers 5xx, authenticated routes return `503 IDENTITY_PROVIDER_UNAVAILABLE` with `Retry-After: 1` and log `api.identity_provider_unavailable`; a revoked session (userinfo 401 or 403), a bad token or a missing grant is still `401 IDENTITY_OR_PRODUCT_ACCESS_DENIED`. Refusal logs now carry the verifier's reason.
- Oathweave tokens are verified with the shared `@hivemagnus/hive-common` verifier instead of hand-rolled `jose` checks: the same RS256, issuer, `embermend` audience, 900-second lifetime, `jti`, actor-type and per-request userinfo rules. The Ardent plugin's client-credentials provider runs on the shared `createServiceTokenProvider()`, which also backs off briefly after a failed token request.
- The API uses the hive-common server kit: every response, errors included, carries `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer` and `X-Frame-Options: DENY`, and a new unauthenticated `GET /health/ready` checks PostgreSQL (503 when it does not answer). The container healthcheck of the API probes `/health/ready`, so a lost database now marks the API unhealthy. `GET /health/live` keeps its body.
- `MAGNUS_URL` may carry a base path (`https://gateway.example.com/magnus`): Magnus routes are joined under it instead of replacing it.
- Dependencies: `@hono/node-server` 2.1.11 (its 2.1.7, 2.1.10 and 2.1.11 security fixes concern `serveStatic` and WebSocket upgrades, which Embermend does not use), `hono` 4.13.22, and the Ardent plugin is tested against `@hivemagnus/ardent` 3.3.0.
- The worker drains on SIGTERM instead of aborting at once: it stops claiming, lets running jobs finish their current receipt or verification wait for up to `EMBERMEND_WORKER_DRAIN_SECONDS` (default 8), and a campaign between actions returns to the queue to resume later instead of becoming `unknown`. A second signal, or the end of the drain time, interrupts as before.
- `EMBERMEND_WORKER_CONCURRENCY` (1-8, default 1) runs that many jobs at once in one worker. Maintenance and schedule delivery now run in their own loop every second, so a long job no longer delays exception expiry or scheduled work.
- Integration tests cover maintenance and schedule delivery: exception expiry and its outbox notice, one enqueue per due schedule, disabled and not-yet-due schedules, delivery, cancellation of a disabled schedule's occurrence, and an admission failure blocking delivery.
- Contributors can run Embermend locally without Hive: `compose.dev.yaml` starts PostgreSQL, migrations, the API, the worker and a fake Magnus and Oathweave (`scripts/dev/fake-suite.mjs`) behind a generated development CA, with a token helper for a development operator and coordinator. CI validates the Compose file.

### Upgrade notes

- Migration `20261126000000_list_paging` adds `Plan.updatedAt` (backfilled from each plan's newest revision), list-order indexes on `Plan`, `Finding`, `Entity`, `Exception`, `ProfileAssignment` and `Build`, and a partial index on campaign jobs' `payload->>'planId'`. Suite upgrades need `--allow-migrations`. The migration is additive (the new column has a default), so 0.4.0 images keep working against a migrated database if you roll back; plans changed while on 0.4.0 keep their older `updatedAt` and sort lower in the timeline until they change again.
- Clients that treated every authentication failure as a sign-out should retry a 503 (`IDENTITY_PROVIDER_UNAVAILABLE`). Monitoring that alerts on the API container's health now also fires when PostgreSQL is unreachable, because the healthcheck probes `/health/ready`.
- Clients that read the plain list arrays keep working unchanged. To read beyond the legacy bound, follow `x-next-cursor` or request pages with `limit`.
- Docker and Compose send SIGKILL 10 seconds after SIGTERM unless `stop_grace_period` is longer, so keep `EMBERMEND_WORKER_DRAIN_SECONDS` below the worker container's grace period.
- New optional settings: `EMBERMEND_IDENTITY_GRANTS_FILE` (configure it or `EMBERMEND_IDENTITY_GRANTS`, not both), `EMBERMEND_WORKER_DRAIN_SECONDS` and `EMBERMEND_WORKER_CONCURRENCY`. 0.4.0 does not read the grants file, so put the grants back in `EMBERMEND_IDENTITY_GRANTS` before rolling back.
- Ardent plugin callers that matched `EMBERMEND_HTTP_<status>_INSPECT_AUTHORITATIVE_STATE` now get Embermend's own error code instead.
- npm publishing stays off: none of the packages is on npm until the owner enables `EMBERMEND_NPM_PUBLISH`.

## [0.4.0] - 2026-11-26

- Security: the worker checks the stored authority of every job and scheduled delivery against the current `EMBERMEND_IDENTITY_GRANTS` before acting. Removing an operator's grant, changing its kind or narrowing its scope used to leave queued or resumed campaigns and recurring scans and assessments running under the old grant. Such a job now fails with `ACTOR_GRANT_REVOKED`, `ACTOR_KIND_CHANGED` or `ACTOR_SCOPE_REVOKED` (audit `job.authority-revoked`), and a scheduled occurrence is blocked (audit `schedule.blocked`). Removed permissions are intersected away (audit `job.authority-narrowed` or `schedule.authority-narrowed`), so work continues only while it still has the permission its normal admission checks. No migration.
- The worker loop logs and backs off (up to 30 seconds) when maintenance, schedule delivery or a claim fails, for example while PostgreSQL is unavailable, instead of exiting without a message.
- Server-side failures are logged as structured, redacted JSON lines on stderr with the request ID: API 500 responses (`api.request_failed`), refused authentication, which includes identity-provider outages (`api.authentication_refused`), and unexpected worker failures (`worker.job_failed`). Lines carry error names and codes, never messages. API responses now carry `x-request-id`.
- CI runs the verify and integration gates on Node 24.22.3 and 26.13.1 (the image runtime) and fails on any moderate or higher `npm audit --omit=dev` finding.
- README and implementation status name the current suite pins: Hive 3.14.3 pins Embermend 0.3.4 with Magnus 3.3.6 and HiveXUI 0.12.0.

### Upgrade notes

- Work stops when its stored authority no longer matches `EMBERMEND_IDENTITY_GRANTS`. After upgrading, queued or resumed jobs whose operator grant was removed, changed kind or lost scope fail with an `ACTOR_*` code, and scheduled occurrences of that operator are blocked; neither is retried. Review `job.authority-revoked`, `job.authority-narrowed`, `schedule.blocked` and `schedule.authority-narrowed` audit entries, and recreate the work under an operator that holds a current grant if it should continue.
- No migration and no new setting.

## [0.3.4] - 2026-11-20

- Security: force `effect` to 3.22.1 through an npm override, fixing CVE-2026-121707 (ReDoS in `Schema.TemplateLiteral`) in the container images. Its only consumer is the Prisma CLI configuration loader used for migrations, not request handling. No migration.

## [0.3.3] - 2026-11-20

- Redact private-key blocks with a linear scan instead of a regex that took quadratic time on text with many unmatched `-----BEGIN …PRIVATE KEY-----` markers (CodeQL `js/polynomial-redos`). The same blocks are redacted, with their line count kept.

## [0.3.2] - 2026-11-15

- Update `@hivemagnus/hive-common` to 0.5.0. Through its log redaction, the suite audit export now also masks URL credentials without a user or without a password (`scheme://:password@host`, `scheme://token@host`) and detail values under keys containing `jwt`, `bearer` or `signature`. The HiveEvent feed sorts and resumes with the shared `(occurredAt, id)` comparators, which order events exactly as before.

## [0.3.1] - 2026-11-13

- Keep the `authorizationId` of a policy authorization in the suite audit export instead of masking it as a secret, and hold the 4 KB details bound after redaction.
- Omit a source file that is not UTF-8 from a repository scan as `unsupported-encoding` (partial coverage) instead of failing the whole scan.

## [0.3.0] - 2026-11-12

- Serve the suite audit export at `GET /api/v1/audit/export` for Cindertrace: every committed audit row as a strict HiveAuditRecord v1 (`hiveAuditRecordSchema`, `hiveAuditPageSchema`), oldest first by `(createdAt, id)` with opaque cursors and no retention window. It requires the new `embermend:audit:read` permission: service accounts read every installation, operators their own. Each page's `nextCursor` is its last record's cursor; it is `null` only when a page is empty. The optional `OATHWEAVE_NATIVE_ISSUERS` setting accepts native-issuer Oathweave service tokens, limited to `audit:read`. Migration `20261112000000_audit_export` adds an `Audit (createdAt, id)` index for the cross-installation scan and records the actor kind on new audit rows. The route is in the OpenAPI document and the browser contracts.
- Add the opt-in `emberpath` inference preset, an alias of `openai-compatible` that takes an HTTPS Emberpath `url` (the API is `<url>/v1`) and defaults `ref` to `emberpath` and `tokenEnv` to `EMBERPATH_API_KEY`. Existing provider configurations are unchanged.

## [0.2.0] - 2026-11-12

- Serve the Hive:Magnus event feed at `GET /api/v1/hive/events`: HiveEvent v1 records derived from committed audit rows for new recommendations, decisions, campaign pauses and verification stops, and failed or unknown execution outcomes, with the recommendation read rules, 14-day retention, cursor paging and strict `@hivemagnus/hive-common` validation. The route is in the OpenAPI document and the browser contracts (`hiveEventSchema`, `hiveEventPageSchema`).

- Document the completed reference acceptance, the signed-suite installation and restore, and the scoped production assessment rollout.

## [0.1.0] - 2026-11-12

- Add gated native multi-architecture runtime and scanner releases with exact scanned configurations, SBOMs, provenance, compatibility metadata and attested public package tarballs.
- Retain extended disposable campaign, source-to-image, credential, exception, outage, hostile worker and temporary-container acceptance evidence.

- Preserve the reviewed worker executable alias when using the patched shared runtime, and exercise source/preparation entry commands in image CI.

- Keep application-wide finding and campaign-report reads within the reader's runtime subject scope; verification history follows only visible occurrences.

- Require independent security evidence for the current immutable controlling artifact before code, dependency or image runtime closure; container-only repairs can remain recorded mitigations.

- Expose typed campaign reports and exception-expiry reads to Ardent without granting exception acceptance or other operator authority.

- Publish independently reviewed OCI artifacts through a separate scoped decision, preserving platform and attestation digests; reconcile lost registry replies through reads without replaying writes.

- Scope source findings and scanner evidence to their application independently of worker hosts, retaining versioned execution references so supported findings survive worker replacement without granting access to host evidence.

- Recheck repository identity and current disclosure, execution and path policy immediately before queued source work is admitted; record known refusals without dispatch or invented unknown ownership.

- Derive authorization and other non-sink finding anchors from source syntax rather than variable model explanations, preserving supported file moves and flagging duplicate anchors for review.

- Bind globally distinct deployment records to Magnus resources within the exact target namespace, preserving native identifiers and refusing ambiguous mappings before rollout.

- Yield deliberate canary-verification waits durably so a single worker can run independent assessments, then resume the same campaign job without extending its deadline or replaying admitted actions.

- Keep staged campaigns waiting for independent canary verification within their original deadline, rechecking authorization and pause before the next action.
- Preserve ambiguous code anchors as separate reviewable findings and retain every credential-exposure location with distinct immutable evidence.

- Preserve confirmed campaign failure as a terminal observation, validate future container-agent scope/identity contracts, and let an existing authorized human operator make a separate exact recovery decision without requiring another human identity.

- Add separately approved unknown-owner settlement with fresh independent effect review, exact native request/fence binding and read-only adoption after lost acknowledgement. Ownership release preserves the unknown historical outcome and does not close findings or resume campaigns.

- Reuse retained completed assessment receipts after interrupted result checkpoints, preserving immutable evidence and original request binding without redispatch. Older interrupted observers also retain the already-ingested evidence timestamp while all other immutable fields must still match.

- Require the verification operation for verified closure; finding ingestion preserves immutable occurrence identities and cannot invent source/runtime verification.

- Use an explicit public automation identity for provider-created commits instead of inheriting an operator profile email.

- Reconcile a lost PR-creation reply through exact branch/head/operation evidence without another write; permit separately authorized no-effect recovery when no provider mutation was reserved, with concurrent admission guards.

- Retain complete managed assessment identities and observe original receipts after worker loss or execution deadlines, without redispatch or clearing cancellation; preserve verified history on duplicate evidence ingestion.

- Evaluate GitHub operations by permission and live merge readiness instead of rejecting repository administrators; explicitly disable rule bypass and retain asynchronous merge identities for read-only reconciliation.

- Preserve explicit partial scanner coverage on model-broker failures; exercise source reading, preparation and broker errors inside the built container in CI.

- Accept the reviewed Node executable path used by the suite runtime for isolated validation, and verify that image path in CI.

- Apply monorepo application scope before reading scanner files or spending source budgets; retain excluded, unsupported and unsafe filesystem entries as explicit coverage.

- Add isolated Codex and Claude CLI inference brokers and approved network llama.cpp support, with exact model/version checks, source-disclosure permissions and bounded cancellation.
- Require patched Node.js 24.22.3 or 26.13.1, update builder and CI pins, and upgrade Hono to 4.13.18 for bounded memory when requests arrive in tiny transfer chunks (GHSA-39q9-qp46-w8xg).

- Preserve resource scope across identity reconciliation, policy/plan revisions and campaign membership; serialize finding IDs and require review when a match changes component or classification.

- Consume the suite's released Ardent 3.0.0 plugin API and shared Node runtime image.

- Establish strict TypeScript 6.0.3 workspaces, product contracts, PostgreSQL
  state, authorization, durable jobs, evidence, and verification boundaries.
- Add the custom source-analysis scanner and typed Ardent coordinator plugin.
- Add managed Magnus execution, versioned posture profiles, vendor OVAL/Trivy
  adapters, bounded provider operations and the compact HiveXUI integration.
- Require branch/component-bound source verification, restricted-evidence access,
  exact displayed revisions, authoritative environment checks and independent
  effective-state evidence.
- Retain partial disposable-host and PostgreSQL restore evidence; no release or
  production automation is enabled.

This development record does not establish integrated product acceptance.
