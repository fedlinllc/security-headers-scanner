# Scoring Algorithm

This document explains how the Security Headers Scanner calculates scores, matching [Mozilla Observatory's methodology](https://developer.mozilla.org/en-US/observatory/docs/tests_and_scoring).

## Base Score

Every scan starts at **100 points**.

## Header Penalties (Subtracted if Missing)

| Header | Penalty | Why It Matters |
|--------|---------|----------------|
| Content-Security-Policy | -25 | Without CSP, browsers allow any scripts to run, enabling XSS attacks |
| Strict-Transport-Security | -20 | Without HSTS, users can be downgraded to HTTP via MITM attacks |
| X-Frame-Options | -20 | Without XFO, your site can be embedded in malicious iframes (clickjacking) |
| X-Content-Type-Options | -5 | Without XCTO, browsers may execute files as scripts they shouldn't |

## Header Bonuses (Added if Present with Good Values)

| Header | Bonus | Requirement |
|--------|-------|-------------|
| X-Frame-Options | +5 | Value is `DENY` or `SAMEORIGIN` |
| Referrer-Policy | +5 | Value is a "private" policy (no-referrer, same-origin, strict-origin, strict-origin-when-cross-origin) |

## Additional Checks

### Subresource Integrity (SRI)

| Scenario | Impact |
|----------|--------|
| No external scripts | +5 (nothing to protect) |
| All external scripts have `integrity` attribute | +5 |
| External scripts over HTTPS without SRI | -5 |
| External scripts over HTTP | -50 |

### HTTP to HTTPS Redirection

| Scenario | Impact |
|----------|--------|
| Properly redirects HTTP → HTTPS (same host) | Pass |
| Redirects to different hostname | -5 |
| Redirects to non-HTTPS | -20 |
| No redirect | -10 |

### Cookies

| Scenario | Impact |
|----------|--------|
| HTTPS site with `Secure` flag | Pass |
| HTTPS site missing `Secure` flag | -20 |

## Score Calculation Example

```
Starting score:                     100
Missing CSP:                        -25
Has HSTS (6+ months):                 0  (no penalty, no bonus)
Has X-Frame-Options (SAMEORIGIN):    +5
Missing X-Content-Type-Options:      -5
Has Referrer-Policy (strict-origin): +5
No external scripts:                 +5
Proper HTTP→HTTPS redirect:           0
─────────────────────────────────────────
Final Score:                         85 (A-)
```

## Grade Thresholds

| Score | Grade |
|-------|-------|
| 100+  | A+    |
| 90-99 | A     |
| 85-89 | A-    |
| 80-84 | B+    |
| 70-79 | B     |
| 65-69 | B-    |
| 60-64 | C+    |
| 50-59 | C     |
| 45-49 | C-    |
| 40-44 | D+    |
| 35-39 | D     |
| 30-34 | D-    |
| 0-29  | F     |

## Maximum Possible Score

The maximum score is **135 points**:

```
Base:                               100
X-Frame-Options (DENY/SAMEORIGIN):   +5
Referrer-Policy (private value):     +5
SRI (all scripts protected):         +5
HSTS (with proper config):           +0 (no bonus in Observatory)
CSP (strict policy):                 +0 (no bonus in Observatory)
Optional headers:                    +0 (no penalties, no bonuses)
─────────────────────────────────────────
Maximum:                            135
```

## Differences from Mozilla Observatory

This implementation aims to match Observatory exactly, but note:

1. **Cookie checking is limited** — We only see `Set-Cookie` in the initial response
2. **Third-party script analysis** — We check SRI in the HTML, same as Observatory
3. **Redirect checking** — We follow Observatory's logic for same-host requirements

For the most authoritative score, always cross-reference with [Mozilla Observatory](https://observatory.mozilla.org/).

