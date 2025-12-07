# Security Headers Reference

Quick reference for all security headers checked by the scanner.

---

## Content-Security-Policy (CSP)

**Purpose:** Prevents Cross-Site Scripting (XSS) and data injection attacks.

**Recommended Value:**
```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'
```

**Key Directives:**
- `default-src` — Fallback for other directives
- `script-src` — Controls script sources
- `style-src` — Controls stylesheet sources
- `img-src` — Controls image sources
- `frame-ancestors` — Controls who can embed your site

**Best Practice:** Use nonces (`'nonce-abc123'`) instead of `'unsafe-inline'` for inline scripts.

---

## Strict-Transport-Security (HSTS)

**Purpose:** Forces browsers to use HTTPS for all future requests.

**Recommended Value:**
```
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
```

**Parameters:**
- `max-age` — Seconds to remember HTTPS-only (31536000 = 1 year)
- `includeSubDomains` — Apply to all subdomains
- `preload` — Submit to browser preload lists

**Minimum:** `max-age=15768000` (6 months) to pass Observatory checks.

---

## X-Frame-Options

**Purpose:** Prevents clickjacking by controlling iframe embedding.

**Recommended Value:**
```
X-Frame-Options: DENY
```

**Options:**
- `DENY` — Never allow framing (most secure)
- `SAMEORIGIN` — Only allow framing by same origin

**Note:** `ALLOW-FROM` is deprecated. Use CSP `frame-ancestors` instead.

---

## X-Content-Type-Options

**Purpose:** Prevents browsers from MIME-sniffing responses.

**Required Value:**
```
X-Content-Type-Options: nosniff
```

This prevents browsers from interpreting files as a different MIME type than declared.

---

## Referrer-Policy

**Purpose:** Controls how much referrer information is sent with requests.

**Recommended Value:**
```
Referrer-Policy: strict-origin-when-cross-origin
```

**Options (most to least private):**
1. `no-referrer` — Never send referrer
2. `same-origin` — Only send to same origin
3. `strict-origin` — Send origin only, HTTPS→HTTPS only
4. `strict-origin-when-cross-origin` — Full URL to same origin, origin only cross-origin

**Avoid:** `unsafe-url` — Sends full URL including path and query string.

---

## Permissions-Policy

**Purpose:** Controls browser features like camera, microphone, geolocation.

**Recommended Value:**
```
Permissions-Policy: geolocation=(), camera=(), microphone=(), payment=()
```

**Syntax:**
- `feature=()` — Disable for all
- `feature=(self)` — Enable for same origin only
- `feature=*` — Enable for all (dangerous)

---

## Cross-Origin-Opener-Policy (COOP)

**Purpose:** Isolates browsing context from cross-origin openers.

**Recommended Value:**
```
Cross-Origin-Opener-Policy: same-origin
```

**Options:**
- `same-origin` — Isolate from cross-origin documents
- `same-origin-allow-popups` — Allow popups to break isolation
- `unsafe-none` — No isolation (default)

---

## Cross-Origin-Resource-Policy (CORP)

**Purpose:** Controls which origins can load your resources.

**Recommended Value:**
```
Cross-Origin-Resource-Policy: same-origin
```

**Options:**
- `same-origin` — Only same origin can load
- `same-site` — Same site can load
- `cross-origin` — Any origin can load

---

## Quick Implementation

### Cloudflare (Transform Rules)

```
# Response Headers → Modify Response Header

Content-Security-Policy: default-src 'self'
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: geolocation=(), camera=(), microphone=()
```

### Nginx

```nginx
add_header Content-Security-Policy "default-src 'self';" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "geolocation=(), camera=(), microphone=()" always;
```

### Apache

```apache
Header always set Content-Security-Policy "default-src 'self';"
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
Header always set X-Content-Type-Options "nosniff"
Header always set X-Frame-Options "DENY"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
Header always set Permissions-Policy "geolocation=(), camera=(), microphone=()"
```

### Vercel (`vercel.json`)

```json
{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "Content-Security-Policy", "value": "default-src 'self'" },
        { "key": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains; preload" },
        { "key": "X-Content-Type-Options", "value": "nosniff" },
        { "key": "X-Frame-Options", "value": "DENY" },
        { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" }
      ]
    }
  ]
}
```

---

## Further Reading

- [MDN Web Security Guidelines](https://developer.mozilla.org/en-US/docs/Web/Security)
- [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)
- [Mozilla Observatory](https://observatory.mozilla.org/)
- [Security Headers Quick Reference](https://securityheaders.com/)

