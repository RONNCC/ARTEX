# Skill pack roadmap

Where the bundled skill set can grow next, and what each addition buys. Skills are
plain directories under `skills/` (see `README.md`); nothing here needs Go changes.

## Shipped in this round

| Skill | Gap it closes |
|---|---|
| `cloud-security` | Cloud/container surface: IMDS credential theft, exposed object storage, IAM privesc, SSRF-to-metadata, Kubernetes API/kubelet/etcd |
| `active-directory` | Internal AD: Kerberos roasting, lockout-aware spraying, NTLM relay, ACL/ADCS abuse, BloodHound |
| `deserialization` | Java/PHP/Python/.NET/Node/Ruby object payloads, non-destructive PoC discipline, source review |
| `jwt-oauth` | Identity-protocol deep dive: JWT forgery/confusion, weak secrets, refresh-token confusion, OAuth/OIDC/SAML flows |
| `race-conditions` | TOCTOU/concurrency: limit overrun, double spend, one-time tokens, quota counters, check-then-act review |
| `graphql-depth` | Deep GraphQL: introspection tiers, authz abuse, depth bypass, persisted queries, resolver injection, subscriptions |
| `saml-depth` | SAML 2.0: XSW variants, signature exclusion/relocation, assertion confusion, XXE, replay, RelayState, IdP confusion |

## Next candidates, cheapest first

1. **Firmware / IoT** - binwalk extraction, hardcoded-credential greps, emulation
   (qemu-user) for a single service, UART/JTAG notes. No new image dependencies for
   static work; emulation needs qemu, which is a runtime install.
2. **iOS dynamic** - only meaningful with a jailbroken device or a corellium-style
   service; static Mach-O analysis (otool, class-dump) works today and belongs in
   `android-surface`-style shape for iOS.

## Cross-cutting ideas

- **Skill-index hygiene**: every skill's `description` is the only thing the agent sees
  before loading it; keep "invoke when" phrasing concrete (see the new four).
- **Wordlists**: bundled lists live in `wordlists/` and are copied to `/opt/wordlists`
  in the worker image. A skill that needs a specific list should name the fallback,
  because a GHCR image may ship fewer tools than a source build.
- **Prove-before-report**: new skills should repeat the finding-quality gate: a
  finding needs a replayable request/response pair, not a hypothesis.
