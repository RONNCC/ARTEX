---
name: race-conditions
description: "Invoke this skill when testing for time-of-check/time-of-use and concurrency flaws on an authorized target: redeeming a coupon or gift card twice, double-spending a withdraw or transfer, voting or liking past a limit, reusing a one-time token (reset link, OTP, invite), bypassing rate-limit or quota counters, or racing file uploads. Covers detecting the window with parallel requests, proving it from final state, and reading check-then-act patterns in source."
---

# Race Conditions (TOCTOU and limit overrun)

A race condition is a window where two requests both pass a check before either one commits. In web apps the exploitable form is usually **limit overrun**, not memory corruption: a resource meant to be single-use is used twice, or a counter meant to cap is exceeded. Work only under an authorized engagement. A race finding exists only when the **persisted final state** proves it (two redemptions, a negative balance, a count above the limit) - two `200 OK` responses alone prove nothing.

## Boundaries

- Only your own test accounts and resources created for the test. Never race another user's balance, vote count, or object.
- Cap concurrency at a handful of requests (2 to 20). A race test is not a stress test: no load, no denial of service.
- Prefer reversible effects: redeem, vote, transfer between your own accounts. Avoid delete, mass assignment on shared data, or anything irreversible.
- Reset state between attempts and record the starting state (balance, count, coupon id) before each run.
- Evidence per finding: the request capture, the concurrency script, the final state read back with a separate GET, and a sequential control run.

## When to use

1. An endpoint mutates a counter or a balance: redeem, withdraw, transfer, tip, vote, like, follow, claim, invite, refund, order state.
2. A resource is meant to be single-use: coupon, gift card, invite code, password-reset link, OTP, email-verification token, one-time download.
3. A limit is enforced by a check: "max 1 per user", "100 requests/hour", "5 free credits", upload size or count.
4. Source shows check-then-act without atomicity (see the source-review checklist).

Not for a plain missing authorization check (that is api-security) or for performance and load problems.

## Where the window lives

| Surface | Typical check | Successful race gives you |
|---|---|---|
| coupon / promo redeem | "not yet used" read, then mark used | same coupon credited twice |
| gift card / balance credit | read balance, add, write | double credit |
| withdraw / transfer | `balance >= amount`, then debit | debit twice, negative balance or double payout |
| vote / like / rating | "has voted?" then insert | multiple votes from one user |
| one-time token (reset, OTP, invite) | token lookup, then delete | token used twice |
| rate limit / quota | counter read, compare, increment | more requests than the limit |
| file upload | size or count check, then write | upload past quota, overwrite another upload |
| reward claim / refund / order state | status check, then transition | double refund, double claim |

## Phase 1: detect

- [ ] Identify the state-changing request and capture it exactly (Burp, curl, or the app's own fetch).
- [ ] Determine what effect is observable: balance, count, list length, response body, ledger entry.
- [ ] Send N identical requests in parallel, each with a distinct marker where the app allows it (different idempotency key, a per-request note field) so each success can be attributed.
- [ ] Read the final state back with a separate GET, not from the parallel responses.
- [ ] Count successes in the responses **and** in the persisted state. Disagreement between them is itself a signal.
- [ ] Repeat with N = 2, 5, 10, 20 only. Stop when state shows the overrun.
- [ ] Reset state and retry once to rule out a fluke.
- [ ] Check idempotency: replaying the same `Idempotency-Key` should give one effect. A money endpoint with no idempotency key is a finding on its own.

## Phase 2: exploit (single-overrun sync)

- [ ] Last-byte sync: open N sockets, send all but the final byte of each request, then release the last byte on all sockets together. This lines up server-side processing far better than N threads.
- [ ] python3 + `http.client`: build the request bytes once, write header and body minus the last byte, flush, then send the last byte across all sockets in a tight loop.
- [ ] python3 + `concurrent.futures.ThreadPoolExecutor` with a `threading.Barrier` as the simple version; the barrier releases all threads together.
- [ ] `ffuf -t N -d @body` as the coarse version, for wide windows.
- [ ] Burp Repeater "send group in parallel" or Turbo Intruder (gate script) when Burp is present.
- [ ] Multi-step races (two endpoints that must interleave): race the pair A/B rather than N of A.
- [ ] Keep the artifact: script, raw output, and the final state dump.

## Phase 3: confirm

- [ ] Final state proves it: coupon credited +2 for one coupon, 2 votes from one user, 15 requests served against a limit of 10, a withdrawal posted twice.
- [ ] Attribute each overrun to the race, not to retries or a double-submit UI. Re-run sequentially to show the limit holds when serialized.
- [ ] Severity: money or points overrun > one-time token reuse > vote or count inflation > rate-limit bypass. Note amplification (per attempt, repeatable?).
- [ ] Report with: request capture, concurrency script, before/after state, and the sequential control run.

## Source review checklist

- [ ] check-then-act: `if (!used) { ...markUsed() }` with no transaction or lock around both.
- [ ] SELECT then UPDATE with no `FOR UPDATE`, no transaction, no conditional update. The atomic fix is `UPDATE ... WHERE used = false` plus a rowcount check.
- [ ] No unique constraint on `(user_id, coupon_id)` or `(user_id, vote_id)`. The database is the real gate.
- [ ] Read-modify-write on a counter: `x = get(); set(x + 1)` instead of an atomic increment.
- [ ] In-process mutex or map lock that does not survive multiple replicas or workers (Next.js handlers, serverless, Go with more than one instance).
- [ ] Balance checked in app code only, with no DB constraint or serializable transaction behind it.
- [ ] Non-idempotent handler behind retry middleware or an at-least-once queue.
- [ ] Upload quota checked, then written, with no lock; or the file written before its size is checked.
- [ ] `INSERT ... ON CONFLICT DO NOTHING` without checking whether the insert actually happened.
- [ ] Redis `GET` then `SET` for a lock or counter instead of `SETNX`, `INCR`, or a Lua script.
- [ ] Token checked by one call and consumed by a later, separate call (verify endpoint, then use endpoint).

## Tools

| Tool | Use | Fallback |
|---|---|---|
| python3 + `http.client` (raw sockets, last-byte sync) | precise race | always present |
| python3 + `concurrent.futures` + `threading.Barrier` | simple parallel burst | always present |
| ffuf `-t N -d @body` | wide-window races | always present |
| Burp Repeater parallel send / Turbo Intruder | when Burp exists | python3 |
| requests | convenience | `http.client` |
| curl in a `&` loop | quick smoke only, jittery | python3 |

## Environment notes

- python3 and ffuf are always present. Burp, Turbo Intruder, and requests may be absent; check before naming a tool in a plan.
- Touch only systems inside the engagement scope.
- Keep the target state known and resettable: starting balance, coupon count, vote count.

## Completion self-check

- [ ] every race claim is backed by persisted state, not just response codes
- [ ] a sequential control run is recorded, showing the limit holds without concurrency
- [ ] concurrency stayed small (20 or fewer), only own test resources touched
- [ ] script, output, and before/after state are in the work dir
- [ ] target state reset or documented after testing
