---
name: saml-depth
description: "Invoke this skill for deep SAML 2.0 testing on an authorized target: an SP or IdP login flow whose assertion can be wrapped, replayed, relocated or accepted unsigned, a NameID or attribute that must be tampered with, RelayState or ACS redirect abuse, IdP confusion, or SAML metadata that leaks endpoints and keys. Complements jwt-oauth, which covers the SAML flow only at summary level; this is the SAML-specific deep dive."
---

# SAML 2.0 Deep Dive (SP / IdP)

The counterpart of the SAML summary in `jwt-oauth`: same authorized engagement, far more depth. The standing finding quality gates and the adversarial gate in your system prompt apply throughout. A SAML finding is confirmed only when a modified assertion or response is accepted by the real SP and lands you in a session with privileges the legitimate flow did not give you.

## Boundaries

- Test only with your own test account on the target SP. Never forge or replay another user's assertion, and never aim at a production IdP.
- Prove bypass by logging in as your own account with an elevated role, or by proving an unsigned or wrapped assertion is accepted. Do not attempt lateral access into other tenants or users.
- Replay tests are one-shot per captured assertion: keep a copy of every original and modified response before use.
- Keep every artifact: original Base64 SAMLResponse, decoded XML, the modified XML, the exact POST, the exact response.

## When to use

1. The app authenticates through an enterprise SSO button, `/saml/acs`, `/SAML/SSO`, `/adfs/ls/`, or a `SAMLRequest=` redirect.
2. You hold a valid session from a test account and want to see what the SP actually validates.
3. Metadata is exposed (`/saml/metadata`, `/FederationMetadata/2007-06/FederationMetadata.xml`, `/.well-known/saml-configuration`).
4. You have already mapped endpoints with `api-recon` and now need to break the identity layer.

## The flow as an attacker sees it

```text
SP-initiated:  browser -> SP  (AuthnRequest, RelayState)
               SP -> IdP    (redirect / POST binding, deflated XML)
               IdP -> user  (login)
               IdP -> SP    (SAMLResponse POST to ACS, RelayState echoed back)
IdP-initiated: IdP -> SP    (unsolicited SAMLResponse POST to ACS, no AuthnRequest)
```

Trust-relevant elements inside `samlp:Response`: `ds:Signature`, `saml:Issuer`, `samlp:Status`, `saml:Assertion` (`ds:Signature`, `Issuer`, `Subject/NameID`, `Conditions/NotBefore|NotOnOrAfter`, `AudienceRestriction`, `SubjectConfirmationData Recipient|InResponseTo`), `saml:AuthnStatement`, `saml:AttributeStatement`.

## Phase 1: recon

- [ ] Capture one full login in Burp or the browser. Note both bindings (HTTP-Redirect = deflated query string, HTTP-POST = Base64 form field).
- [ ] Pull metadata from SP and IdP: endpoints (`SingleSignOnService`, `AssertionConsumerService`, `SingleLogoutService`), signing certificates, `NameIDFormat`, requested attributes.
- [ ] Note the ACS URL, its index, and whether multiple ACS endpoints exist.
- [ ] Check for `RelayState` handling, `Destination`, `InResponseTo`, and whether the SP does IdP-initiated (unsolicited) logins.
- [ ] Fingerprint the SP stack (Office 365, Okta, Shibboleth, Keycloak, Auth0, ADFS, Salesforce): each has known parser quirks.

## Phase 2: decode and rebuild

```bash
# POST binding: form value -> XML
# (take the SAMLResponse value from the captured request)
echo "$SAML_RESPONSE" | base64 -d > resp.xml

# HTTP-Redirect binding: inflate the deflated SAMLRequest/SAMLResponse
python3 - <<'PY'
import sys, zlib, base64, urllib.parse
raw = urllib.parse.unquote(sys.argv[1])
print(zlib.decompress(base64.b64decode(raw), -15).decode())
PY "$SAML_REQUEST"

# pretty-print, re-encode for POST
xmllint --format resp.xml > resp.pretty.xml
base64 -w0 resp.pretty.xml > resp.b64        # macOS: base64 -i resp.pretty.xml -o resp.b64
```

Browser tooling when installed: SAML Chrome Panels (Developer Tools) to decode, edit and re-inject a response without leaving the browser.

Keep `Signature` intact when you only change bytes outside it; any change inside the signed element invalidates the digest.

## Phase 3: signature attacks

Signature validation pitfalls, in the order they usually pay off:

- [ ] Signature exclusion: delete the `ds:Signature` element entirely. Also try removing only the assertion's signature while keeping the response's, and vice versa.
- [ ] Signature moved: relocate the `ds:Signature` to another element (for example `Response` to `Assertion`) or to a wrapper outside the processed subtree.
- [ ] XSW variants 1-8 (XML Signature Wrapping): the signed assertion is preserved intact somewhere the signature check finds it, while a second, unsigned (or differently signed) assertion sits where the business logic reads it. Classic layouts:
  - 1: signed assertion moved into an `Extensions` element; malicious assertion is the original one, modified.
  - 2: malicious assertion wraps the original signed assertion.
  - 3: signed assertion moved into the modified assertion's `Subject` or `Advice`.
  - 4: signed assertion moved into a new `Assertion` after the original position.
  - 5: as 4, with the signature copied to an unsigned sibling.
  - 6: signed assertion moved into `SubjectConfirmationData` or a similar child.
  - 7: signed assertion hidden inside `Extensions`, modified assertion replaces it at the original path.
  - 8: signed assertion placed in `AttributeValue`, or in a comment/CDATA-adjacent location.
- [ ] Signature on `Response` only, assertion modified: many SPs verify the response signature and never the assertion.
- [ ] Certificate trust: does the SP accept any embedded certificate, or one from metadata it does not pin? Swap `KeyInfo/X509Certificate` for your test cert.
- [ ] Self-signed assertion accepted when the response is signed by the real IdP.
- [ ] Weak digest / signature algorithm (`SHA1`, `RSA-SHA1`).

```python
# python3 + lxml fallback: wrap the signed assertion, swap in a modified copy
from lxml import etree
NS = {"samlp":"urn:oasis:names:tc:SAML:2.0:protocol",
      "saml":"urn:oasis:names:tc:SAML:2.0:assertion",
      "ds":"http://www.w3.org/2000/09/xmldsig#"}
t = etree.parse("resp.xml")
root = t.getroot()
assertion = root.find("saml:Assertion", NS)
evil = etree.fromstring(etree.tostring(assertion))          # modified copy
num = evil.find(".//ds:Signature", NS)
evil.remove(num)                                           # strip its signature
# move the signed original into Extensions, keep the evil one at the original path
ext = etree.SubElement(root, "{urn:oasis:names:tc:SAML:2.0:protocol}Extensions")
ext.append(assertion)
root.replace(assertion, evil)
open("resp.xsw.xml","wb").write(etree.tostring(t, xml_declaration=True))
```

## Phase 4: assertion and parser attacks

- [ ] Unsigned assertion accepted (signature exclusion already covers the plain case; also try a forged assertion from a different issuer when no signature is required).
- [ ] Comment injection in `NameID` / attributes: `admin@example.com<!---->.evil@example.com` or `admin<!---->@example.com`. Different parsers see different values; test whether the SP authenticates as `admin@example.com`.
- [ ] Audience confusion: change `AudienceRestriction/Audience` to the SP; keep the signature valid by only editing outside the signed block where possible.
- [ ] Recipient / Destination confusion: edit `SubjectConfirmationData/@Recipient` and `Response/@Destination` to the real ACS when the assertion was minted for another SP.
- [ ] `NotBefore` / `NotOnOrAfter` not enforced: replay an expired assertion.
- [ ] `InResponseTo` not checked (supports IdP-initiated or replay).
- [ ] XXE in SAML XML: add a `!DOCTYPE` with an external entity pointing at `file:///etc/passwd` or an in-scope OOB host, submit to the ACS, and read the reflected error or callback. Also try billion-laughs within the impact budget only.
- [ ] Attribute tampering: `role`, `groups`, `memberOf`, `isAdmin` in `AttributeStatement` (only if unsigned / outside the signed block).
- [ ] XML parser differentials: duplicate `ID` attributes, DOCTYPE handling, namespace confusion.

## Phase 5: redirect, replay and IdP confusion

- [ ] RelayState open redirect: set `RelayState=https://{attacker-host}/` (or `//{attacker-host}`) and see whether the SP redirects there after login. Keep the signed SAMLResponse untouched.
- [ ] RelayState injection into the ACS form action, or reflected into a page unescaped.
- [ ] Assertion replay: resend the same SAMLResponse twice. If both succeed, no `InResponseTo`/one-time-use tracking. Note the outcome; do not loop.
- [ ] IdP confusion: register or use a second IdP in scope, or a test IdP you control, and see whether the SP accepts its assertion for a user of the first IdP (same `Issuer` spoofing, shared certificate).
- [ ] ACS URL confusion: post to another ACS index, or to the SP of another tenant in the same estate.
- [ ] LogoutRequest / LogoutResponse signature gaps (SLO abuse, session fixation).
- [ ] Metadata tampering: if the SP fetches IdP metadata from an in-scope URL, can you alter the signing cert or endpoint?

## Tooling

| Tool | Use | Notes |
|---|---|---|
| Burp + SAML Raider | intercept, decode, XSW, cert swap, resign | only where a Burp instance exists; the extension is a Kali/plugin addition |
| SAML Chrome Panels | browser-side decode and re-inject | extension; may be absent |
| python3 + lxml | parse, wrap, rebuild, sign | always available; the fallback for every attack above |
| xmllint | format, validate, pretty-print | part of libxml2, usually present |
| openssl | inspect certs, sign test assertions | always available |
| xmlsec1 | sign an assertion with your test key | may be absent; use python `signxml` if installed |

Re-signing with your own key only helps when the SP trusts an embedded or attacker-supplied certificate; otherwise keep the original signature valid and move the signed element (XSW).

## Environment notes for this platform

- The worker runs as uid 10001 with python3, curl, openssl and xmllint; SAML Raider, the Chrome panels, Burp and xmlsec1 are installed only at runtime and may be absent. The python3 + lxml snippets are the fallback.
- Network access goes through the egress proxy; the target SP, the IdP and any OOB callback host must be in approved scope. Register the callback host with `network_access` first.
- Targets are always authorized: `{target}` is the SP under test, `{host}` the IdP or callback host, `{user}` your own test account.

## Completion self-check

- [ ] every attempted attack recorded with its result, including the negative ones
- [ ] the accepted modified assertion is bound to a real captured request/response pair
- [ ] no other user's assertion, session or data was touched
- [ ] scratch XML and script files removed, or left in the work dir as evidence
