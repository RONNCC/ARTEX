---
name: graphql-depth
description: "Invoke this skill when the target exposes a GraphQL endpoint and the task is deep GraphQL testing: introspection tiers and schema analysis, authorization abuse through batching, aliases, field-level gaps or global-ID IDOR, depth and complexity limit bypass, persisted-query tampering, CSRF via GET mutations, resolver injection (SQLi/NoSQLi), subscription auth, and GraphQL tooling. api-security covers only the shallow GraphQL checks; this skill is the deep dive."
---

# GraphQL deep testing

One endpoint, the whole application surface behind it. The interesting bugs are rarely in the
transport: they are in what a single query is allowed to reach. Work under an authorized
engagement with accounts created for the test. The standing finding quality gates and the
adversarial gate in your system prompt apply throughout, and an authorization finding only exists
once a second account or role has proven the boundary is real.

## Boundaries

- Alias amplification, depth bombs and cyclic fragments are resource-exhaustion tests: a single
  request with a bounded result, never a load run, only within the engagement's impact budget.
  Most programs forbid denial of service outright.
- Do not exfiltrate real user data to prove a field-level gap. One record you are authorized to
  touch, or your own second account, is the evidence.
- Mutations that delete or corrupt run only against resources created for the test.
- Every finding needs a replayable artifact: exact query, exact response, identity/role context.

## When to use

- api-recon or api-security found a GraphQL endpoint and api-security Phase 4 is done.
- The schema is large, or the app is GraphQL-first (Apollo, Hasura, Graphene, Strawberry, Hot
  Chocolate, graphql-yoga, AWS AppSync), so most logic lives in resolvers.
- Task asks about introspection blocking, batching, depth limits, persisted queries, or
  subscription auth.

## Phase checklists

### Phase 1: endpoint discovery

- [ ] common paths: `/graphql`, `/graphql/`, `/api/graphql`, `/v1/graphql`, `/gql`, `/query`,
      `/graphiql`, `/altair`, `/playground`, `/subscriptions`.
- [ ] a GET in a browser often returns the playground; note whether it is unauthenticated.
- [ ] fingerprint: `graphw00f -t {target}`, or send `{"query":"{ __typename }"}` and read the error
      style and headers. Try POST, GET, and `application/graphql` content type on the same path.

### Phase 2: introspection tiers

```bash
# full introspection
curl -s {target} -H 'Content-Type: application/json' \
  -d '{"query":"{__schema{types{name kind fields{name args{name type{name kind ofType{name}}} type{name kind ofType{name}}}}}}"}'

# partial: schema blocked, types still exposed
curl -s {target} -H 'Content-Type: application/json' -d '{"query":"{__schema{types{name}}}"}'
```

- [ ] tier 1: full introspection returns the whole schema.
- [ ] tier 2: `__type(name:"Query")` works even when `__schema` is blocked.
- [ ] tier 3: walk field-suggestion errors (`Did you mean "user"?`) by hand, or run
      `clairvoyance -u {target} -H 'Authorization: Bearer {token}' -o schema.json`.
- [ ] save: `get-graphql-schema {target} -H 'Authorization: Bearer {token}' > schema.graphql`.

### Phase 3: schema analysis

- [ ] render it: `graphql-voyager` (or `npx graphql-voyager`), or InQL inside Burp against the schema.
- [ ] list all mutations; flag ones named `delete*`, `update*`, `admin*`, `setRole`, `invite`,
      `export`, `resetPassword`, `impersonate`, `createApiKey`.
- [ ] flag deprecated fields: often left with old, weaker authorization.
- [ ] note fields returning `User`, `Admin`, `Payment`, `Secret`, `Token` types, and the
      subscription type (its auth is frequently forgotten).
- [ ] Relay `node(id: ID!)` / `nodes(ids: [ID!]!)`: global-ID lookups, a classic IDOR surface.

### Phase 4: authorization abuse

- [ ] **per-query batching**: send an array `[{"query":...},{"query":...}]`; mix an allowed op with
      a privileged one, or brute force login/OTP in one request to dodge a per-request limiter.
- [ ] **aliasing**: repeat a field under many aliases, each a different id, to enumerate in one
      request: `{a:user(id:1){email} b:user(id:2){email}}`.
- [ ] **field-level authz gaps**: the parent is authorized but a sensitive child field
      (`user.role`, `user.creditCard`, `user.apiKey`) is not checked. Query as a low-priv user.
- [ ] **IDOR through global IDs**: decode base64 node ids (`base64 -d`), re-encode another user's
      id with the same type prefix, query `node(id:)` as A for B's object. Prove with 2 accounts.
- [ ] mutation-level: call an admin mutation as a normal user; add privileged args (`role: ADMIN`,
      `isAdmin: true`) the UI never sends. Read partial data under `errors` too: it often leaks.

### Phase 5: depth and complexity limits

- [ ] probe for a limit: increase depth until the server errors (`Query depth N exceeds maximum`)
      or times out. Record the threshold.
- [ ] bypass with fragments: `query{f1{...F1}} fragment F1 on T{...}` beats a counter that ignores
      fragments.
- [ ] cyclic fragments: `fragment A on T{...B} fragment B on T{...A}` if the server fails to detect
      the cycle.
- [ ] alias multiplication: low depth, exploding breadth, `{a0:user{...} a1:user{...}}` x hundreds.
- [ ] one request only; measure latency and response size and stop once cost is proven.

### Phase 6: persisted-query tampering

- [ ] client sends `sha256Hash`/`persistedQuery` (Apollo APQ)? Send an unknown hash; the server may
      execute a client-supplied query, or answer `PersistedQueryNotFound`.
- [ ] try registering your own query under a hash via `extensions.persistedQuery`.
- [ ] check whether a `query` field is still accepted alongside the hash.

### Phase 7: CSRF via GET mutations

- [ ] send a mutation as GET: `?query=mutation{...}`. If it executes it is CSRF-able.
- [ ] is `Content-Type: application/x-www-form-urlencoded` or `text/plain` accepted? A form-encodable
      type means a cross-site form can send it.
- [ ] confirm no CSRF token and no `SameSite` cookie, then report the cross-site vector.

### Phase 8: injection into resolvers

- [ ] SQL through args: `search(filter:"' OR 1=1--")`, `user(id:"1 union select ...")`. Watch for SQL
      errors, boolean diffs, or time delays.
- [ ] NoSQL (Mongo) via JSON scalar or `input`: `{"username": {"$ne": null}}` through a string-typed
      arg the resolver passes to the driver.
- [ ] other sinks: SSTI in template fields, command injection in export/convert mutations, SSRF in
      `url`/`webhook`/`import` args (metadata-host rules of cloud-security apply).

### Phase 9: subscription auth

- [ ] open a subscription over WebSocket (`graphql-ws` / `graphql-transport-ws`) with no token, then
      a low-privilege token.
- [ ] subscribe to another user's events by passing their id in the arguments.
- [ ] connect-time vs per-event authz: a token valid at connect may not be re-checked per event.

### Phase 10: regression handoff

- [ ] persist each finding as a curl/wscat replay plus the response; note which are one-shot
      (state-dependent) and which are safe to re-run.

## Tooling

| Tool | Use | Fallback |
|---|---|---|
| curl + jq | send every query, replay findings | always available |
| python3 (`requests`/`graphql-core`) | scripted schema walk, batching, alias loops | always available |
| graphql-voyager | visualise the schema | paste schema.graphql into the web UI |
| clairvoyance | recover a schema with introspection disabled | error-message suggestion walk by hand |
| graphw00f | fingerprint the GraphQL engine | error text and headers |
| InQL (Burp) | schema-driven query generation and scanning | python3 template loop over the schema |
| graphql-cop | common misconfiguration checks (introspection, batching, GET mutations, limits) | run each check from the phase lists manually |

Standalone tools may be absent; install at runtime only if network access allows, else use the
curl/python3 fallback. Wordlists: `/opt/wordlists` in the image (`./wordlists` locally).

## Source-review notes

When the GraphQL server's code is in scope (codeaudit), read for:

- resolvers fetching by id with no owner check (`Model.objects.get(id=id)`): the root of IDOR.
- field resolvers returning a sensitive field before the parent's authorization runs.
- depth/complexity limiters with a high cap, or applied to only some operations.
- batching middleware that authorizes per HTTP request, not per operation.
- subscriptions that authenticate the connection but not each event.
- introspection enabled in production, or an unauthenticated playground route.

## Completion self-check

- [ ] the schema was captured (full or reconstructed) and saved in the work dir.
- [ ] every mutation type was listed and the sensitive ones were tested.
- [ ] each authorization finding was confirmed with a second account or role.
- [ ] any depth/alias test stayed within the impact budget and stopped once cost was proven.
- [ ] findings are replayable (query + response + identity); nothing relies on unrun tooling.
