# Embermend Ardent plugin

Load this package through Ardent's reviewed plugin configuration. Set
`EMBERMEND_URL` to the verified HTTPS product endpoint and use the managed
coordinator's scoped Oathweave resource-token provider:
`EMBERMEND_OAUTH_TOKEN_URL`, `EMBERMEND_OAUTH_CLIENT_ID` and
`EMBERMEND_OAUTH_CLIENT_SECRET`. A short-lived `EMBERMEND_TOKEN` is available
for explicitly managed resource-token injection.

The plugin reads scoped inventory/evidence, the recommendations timeline
(`embermend_recommendations`, paged with `nextCursor`) and readiness with its blockers
(`embermend_readiness`), requests host, vulnerability (`embermend_assess_vulnerabilities`)
and isolated preparation work, can ask to cancel a job (`embermend_job_cancel`) or, with an
operator credential, to reconcile one (`embermend_job_reconcile`), proposes structured recommendations, publishes explanations, asks
for deterministic standing-policy evaluation and follows already authorized
work. Its tools cannot approve a plan, change policy, accept an exception or
authorize recovery. The product rechecks permissions and exact plan revisions.
The default OAuth scope matches the suite's read/assessment/preparation ceiling.
`EMBERMEND_OAUTH_SCOPE` can request a reviewed subset of the coordinator's
actual grant, including execution permissions after separate authorization.
Approval, policy, exception and recovery scopes are refused. Credentials never
enter scanned repository code. Publication and execution stay
separate operations. Configure only the permissions actually granted to the
coordinator; enabling tools cannot expand its server-side authority.

A refused request fails with Embermend's own error code as the tool result's `code`
(`SCOPE_OR_PERMISSION_DENIED`, `PLAN_CHANGED`, `TARGET_NOT_ELIGIBLE` and so on; `HTTP_<status>`
when the body names none) and a message `EMBERMEND_HTTP_<status>_<code>`. Only constant-style
codes are passed on, never response text. A 401 drops the cached resource token.

`embermend_job_reconcile` asks Embermend to observe the original work of a job whose outcome
is `unknown` (it never replays it) and returns the observation job's ID. That needs an
operator holding `embermend:jobs:recover` (or the wider `embermend:recover`), so it works only
with an operator's short-lived `EMBERMEND_TOKEN`, and only in a `direct` task: it is not
offered to peer agents or scheduled runs, so they cannot act under the operator's identity. With the OAuth client-credentials provider,
which is always a service principal that Embermend never lets hold either permission, the
tool refuses before sending anything (`OPERATOR_RECOVERY_REQUIRED`, effect `none`): ask an
operator to reconcile the job. An operator token without the permission is refused by
Embermend (`SCOPE_OR_PERMISSION_DENIED`). `embermend:jobs:recover` and `embermend:recover`
are not accepted in `EMBERMEND_OAUTH_SCOPE`.

The package is released with Embermend as an attested tarball on each GitHub release, and
on npm with provenance once trusted publishing is enabled; see [releasing](../../docs/RELEASING.md). Its acceptance scope is in
the [acceptance ledger](../../docs/ACCEPTANCE.md).

The endpoint may be a native service origin or the Hive ingress prefix
`https://suite.example.com/api/embermend`. Tool requests preserve that prefix.
List tools return named object envelopes (`findings`, `entities`, `policies`)
so Ardent's evidence recorder can retain them during actual model tasks.
