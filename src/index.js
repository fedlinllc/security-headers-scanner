/**
 * Security Headers Scanner - Cloudflare Worker
 * 
 * Analyzes HTTP security headers using Mozilla Observatory methodology.
 * 
 * @author Jeremiah Coakley <https://github.com/fedlinllc>
 * @license MIT
 * @see https://fedlin.com - Live implementation
 * @see https://developer.mozilla.org/en-US/observatory/docs/tests_and_scoring
 */

// Mozilla Observatory test definitions with exact scoring
const OBSERVATORY_TESTS = [
  {
    name: 'Content-Security-Policy',
    key: 'content-security-policy',
    altKey: 'content-security-policy-report-only',
    description: 'Prevents XSS and data injection attacks',
    missingPenalty: -25,
    presentBonus: 0,
    strictBonus: 0,
    recommended: "default-src 'self'; script-src 'self'"
  },
  {
    name: 'Strict-Transport-Security',
    key: 'strict-transport-security',
    description: 'Forces HTTPS connections',
    missingPenalty: -20,
    presentBonus: 0,
    preloadBonus: 0,
    includeSubDomainsBonus: 0,
    minMaxAge: 15768000,
    recommended: 'max-age=31536000; includeSubDomains; preload'
  },
  {
    name: 'X-Content-Type-Options',
    key: 'x-content-type-options',
    description: 'Prevents MIME type sniffing',
    missingPenalty: -5,
    presentBonus: 0,
    validValue: 'nosniff',
    recommended: 'nosniff'
  },
  {
    name: 'X-Frame-Options',
    key: 'x-frame-options',
    description: 'Prevents clickjacking attacks',
    missingPenalty: -20,
    presentBonus: 5,
    validValues: ['deny', 'sameorigin'],
    recommended: 'DENY or SAMEORIGIN'
  },
  {
    name: 'Referrer-Policy',
    key: 'referrer-policy',
    description: 'Controls referrer information leakage',
    missingPenalty: 0,
    presentBonus: 5,
    safeValues: ['no-referrer', 'no-referrer-when-downgrade', 'origin', 'origin-when-cross-origin', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin'],
    privateValues: ['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin'],
    unsafeValues: ['unsafe-url'],
    recommended: 'strict-origin-when-cross-origin'
  },
  {
    name: 'Permissions-Policy',
    key: 'permissions-policy',
    altKey: 'feature-policy',
    description: 'Controls browser feature access',
    missingPenalty: 0,
    presentBonus: 0,
    recommended: 'geolocation=(), camera=(), microphone=()'
  },
  {
    name: 'Cross-Origin-Opener-Policy',
    key: 'cross-origin-opener-policy',
    description: 'Isolates browsing context',
    missingPenalty: 0,
    presentBonus: 0,
    recommended: 'same-origin'
  },
  {
    name: 'Cross-Origin-Resource-Policy',
    key: 'cross-origin-resource-policy',
    description: 'Controls cross-origin resource loading',
    missingPenalty: 0,
    presentBonus: 0,
    recommended: 'same-origin'
  }
];

const ADDITIONAL_CHECKS = {
  cookies: {
    name: 'Cookies',
    description: 'Secure cookie configuration',
    missingSecurePenalty: -20,
    missingHttpOnlyPenalty: -10
  },
  sri: {
    name: 'Subresource Integrity',
    description: 'Integrity verification for external scripts',
    missingPenalty: -50
  },
  redirection: {
    name: 'Redirection',
    description: 'HTTP to HTTPS redirect behavior',
    offHostPenalty: -5
  }
};

/**
 * Check for Subresource Integrity on external scripts
 */
function checkSubresourceIntegrity(html) {
  const scriptRegex = /<script[^>]*src\s*=\s*["']([^"']+)["'][^>]*>/gi;
  const scripts = [];
  let match;
  
  while ((match = scriptRegex.exec(html)) !== null) {
    const fullTag = match[0];
    const src = match[1];
    
    const typeMatch = fullTag.match(/type\s*=\s*["']([^"']+)["']/i);
    const scriptType = typeMatch ? typeMatch[1].toLowerCase() : '';
    const isRegularScript = !scriptType || 
                           scriptType === 'text/javascript' || 
                           scriptType === 'application/javascript' ||
                           scriptType === 'module';
    
    if (!isRegularScript) continue;
    
    const isExternal = src.startsWith('http://') || src.startsWith('https://') || src.startsWith('//');
    
    if (isExternal) {
      scripts.push({
        src: src,
        hasIntegrity: fullTag.toLowerCase().includes('integrity='),
        isHttps: src.startsWith('https://'),
        isInsecure: src.startsWith('http://') && !src.startsWith('https://') || src.startsWith('//')
      });
    }
  }
  
  const externalScripts = scripts.length;
  const scriptsWithSri = scripts.filter(s => s.hasIntegrity).length;
  const hasInsecureScripts = scripts.some(s => s.isInsecure);
  const allHaveSri = externalScripts > 0 && scriptsWithSri === externalScripts;
  
  let pass = true;
  let modifier = 0;
  let result = '';
  
  if (hasInsecureScripts) {
    pass = false;
    modifier = -50;
    result = 'sri-not-implemented-and-external-scripts-not-loaded-securely';
  } else if (externalScripts === 0) {
    pass = true;
    modifier = 5;
    result = 'sri-not-implemented-and-no-external-scripts';
  } else if (allHaveSri) {
    pass = true;
    modifier = 5;
    result = 'sri-implemented-and-external-scripts-loaded-securely';
  } else {
    pass = false;
    modifier = -5;
    result = 'sri-not-implemented-but-external-scripts-loaded-securely';
  }
  
  return {
    externalScripts,
    scriptsWithSri,
    allHaveSri,
    hasInsecureScripts,
    pass,
    modifier,
    result
  };
}

/**
 * Check HTTP to HTTPS redirection behavior
 */
async function checkRedirection(originalUrl) {
  let hostname = originalUrl;
  if (hostname.startsWith('http://') || hostname.startsWith('https://')) {
    hostname = hostname.replace(/^https?:\/\//, '');
  }
  hostname = hostname.split('/')[0].toLowerCase();
  
  try {
    const httpResponse = await fetch('http://' + hostname, {
      method: 'HEAD',
      redirect: 'manual',
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; SecurityHeadersScanner/1.0)'
      }
    });
    
    const location = httpResponse.headers.get('location') || '';
    const status = httpResponse.status;
    
    let redirectHost = '';
    try {
      const redirectUrl = new URL(location);
      redirectHost = redirectUrl.hostname.toLowerCase();
    } catch (e) {
      redirectHost = '';
    }
    
    const redirectsToHttps = location.toLowerCase().startsWith('https://');
    const exactSameHost = redirectHost === hostname;
    const isRedirect = status >= 300 && status < 400;
    
    if (!isRedirect) {
      return { pass: false, reason: 'HTTP does not redirect', penalty: -10 };
    }
    
    if (!redirectsToHttps) {
      return { pass: false, reason: 'Redirects to non-HTTPS', penalty: -20 };
    }
    
    if (!exactSameHost) {
      return { pass: false, reason: `Redirects to different host (${hostname} → ${redirectHost})`, penalty: -5 };
    }
    
    return { pass: true, reason: 'Properly redirects HTTP to HTTPS' };
  } catch (e) {
    return { pass: true, reason: 'HTTP not available (HTTPS-only)' };
  }
}

/**
 * Calculate letter grade from numeric score
 */
function calculateGrade(score) {
  if (score >= 100) return { grade: 'A+', color: 'green', label: 'Excellent' };
  if (score >= 90) return { grade: 'A', color: 'green', label: 'Very Good' };
  if (score >= 85) return { grade: 'A-', color: 'green', label: 'Good' };
  if (score >= 80) return { grade: 'B+', color: 'lime', label: 'Above Average' };
  if (score >= 70) return { grade: 'B', color: 'yellow', label: 'Average' };
  if (score >= 65) return { grade: 'B-', color: 'yellow', label: 'Below Average' };
  if (score >= 60) return { grade: 'C+', color: 'orange', label: 'Fair' };
  if (score >= 50) return { grade: 'C', color: 'orange', label: 'Needs Work' };
  if (score >= 45) return { grade: 'C-', color: 'orange', label: 'Poor' };
  if (score >= 40) return { grade: 'D+', color: 'red', label: 'Bad' };
  if (score >= 35) return { grade: 'D', color: 'red', label: 'Very Bad' };
  if (score >= 30) return { grade: 'D-', color: 'red', label: 'Critical' };
  return { grade: 'F', color: 'red', label: 'Failing' };
}

/**
 * Analyze headers and calculate score
 */
function analyzeHeaders(responseHeaders, finalUrl, sriResult = null, redirectResult = null) {
  let score = 100;
  let passed = 0;
  let warnings = 0;
  let missing = 0;
  
  const headersObj = {};
  responseHeaders.forEach((value, key) => {
    headersObj[key.toLowerCase()] = value;
  });
  
  const results = [];
  
  // SRI check
  if (sriResult) {
    score += sriResult.modifier;
    
    if (sriResult.pass) {
      passed++;
      results.push({
        name: 'Subresource Integrity',
        key: 'sri',
        description: 'External scripts loaded securely with integrity',
        status: 'present',
        value: sriResult.externalScripts === 0 
          ? 'No external scripts found' 
          : `${sriResult.scriptsWithSri}/${sriResult.externalScripts} scripts have SRI`,
        recommended: 'Add integrity attribute to all external scripts',
        scoreImpact: sriResult.modifier > 0 ? '+' + sriResult.modifier : sriResult.modifier,
        notes: sriResult.result
      });
    } else {
      if (sriResult.modifier === -50) missing++;
      else warnings++;
      
      results.push({
        name: 'Subresource Integrity',
        key: 'sri',
        description: 'External scripts integrity verification',
        status: sriResult.modifier === -50 ? 'missing' : 'warning',
        value: sriResult.hasInsecureScripts 
          ? 'External scripts loaded over HTTP' 
          : `${sriResult.externalScripts - sriResult.scriptsWithSri} scripts missing integrity attribute`,
        recommended: sriResult.hasInsecureScripts 
          ? 'Load all scripts over HTTPS' 
          : 'Add integrity and crossorigin attributes to external scripts',
        scoreImpact: sriResult.modifier,
        notes: sriResult.result
      });
    }
  }
  
  // Redirection check
  if (redirectResult) {
    if (redirectResult.pass) {
      passed++;
      results.push({
        name: 'Redirection',
        key: 'redirection',
        description: 'HTTP to HTTPS redirect behavior',
        status: 'present',
        value: redirectResult.reason,
        recommended: 'HTTP should redirect to HTTPS on same host',
        scoreImpact: 'Pass',
        notes: null
      });
    } else {
      warnings++;
      score += (redirectResult.penalty || -5);
      results.push({
        name: 'Redirection',
        key: 'redirection',
        description: 'HTTP to HTTPS redirect behavior',
        status: 'warning',
        value: redirectResult.reason,
        recommended: 'HTTP should redirect to HTTPS on same host',
        scoreImpact: redirectResult.penalty || -5,
        notes: null
      });
    }
  }
  
  // Check each header
  for (const test of OBSERVATORY_TESTS) {
    const value = headersObj[test.key.toLowerCase()];
    const altValue = test.altKey ? headersObj[test.altKey.toLowerCase()] : null;
    
    if (value) {
      let headerScore = test.presentBonus || 0;
      let status = 'present';
      let notes = [];
      
      // CSP checks
      if (test.key === 'content-security-policy') {
        const cspLower = value.toLowerCase();
        const hasNonce = cspLower.includes("'nonce-");
        const hasHash = cspLower.includes("'sha256-") || cspLower.includes("'sha384-") || cspLower.includes("'sha512-");
        const hasUnsafeInline = cspLower.includes("'unsafe-inline'");
        const hasUnsafeEval = cspLower.includes("'unsafe-eval'");
        const effectiveUnsafeInline = hasUnsafeInline && !hasNonce && !hasHash;
        
        if (!effectiveUnsafeInline && !hasUnsafeEval) {
          headerScore += test.strictBonus || 0;
          if (hasNonce) notes.push('Uses nonces');
          else if (hasHash) notes.push('Uses hashes');
        } else {
          if (effectiveUnsafeInline) {
            notes.push('Contains unsafe-inline without nonces');
            status = 'warning';
          }
          if (hasUnsafeEval) {
            notes.push('Contains unsafe-eval');
            status = 'warning';
          }
        }
      }
      
      // HSTS checks
      if (test.key === 'strict-transport-security') {
        const hstsLower = value.toLowerCase();
        const maxAgeMatch = hstsLower.match(/max-age=(\d+)/);
        const maxAge = maxAgeMatch ? parseInt(maxAgeMatch[1]) : 0;
        
        if (maxAge < 15768000) {
          notes.push('max-age too short (< 6 months)');
          status = 'warning';
        }
      }
      
      // X-Content-Type-Options check
      if (test.key === 'x-content-type-options' && value.toLowerCase() !== 'nosniff') {
        notes.push('Should be "nosniff"');
        status = 'warning';
      }
      
      // X-Frame-Options check
      if (test.key === 'x-frame-options') {
        const xfoLower = value.toLowerCase();
        if (test.validValues.includes(xfoLower)) {
          notes.push('Properly configured');
        } else {
          headerScore -= test.presentBonus || 0;
          notes.push('Invalid or deprecated value');
          status = 'warning';
        }
      }
      
      // Referrer-Policy check
      if (test.key === 'referrer-policy') {
        const rpLower = value.toLowerCase();
        if (test.unsafeValues && test.unsafeValues.includes(rpLower)) {
          headerScore -= test.presentBonus;
          notes.push('Unsafe value');
          status = 'warning';
        } else if (test.privateValues && test.privateValues.includes(rpLower)) {
          notes.push('Private policy');
        }
      }
      
      score += headerScore;
      if (status === 'present') passed++;
      else warnings++;
      
      results.push({
        name: test.name,
        key: test.key,
        description: test.description,
        status: status,
        value: value.length > 200 ? value.substring(0, 200) + '...' : value,
        recommended: test.recommended,
        scoreImpact: headerScore !== 0 ? (headerScore > 0 ? '+' + headerScore : headerScore) : 'Pass',
        notes: notes.length > 0 ? notes.join(', ') : null
      });
      
    } else if (altValue) {
      warnings++;
      const partialPenalty = Math.floor((test.missingPenalty || 0) / 2);
      score += partialPenalty;
      
      results.push({
        name: test.name,
        key: test.key,
        description: test.description,
        status: 'warning',
        value: 'Report-Only/Legacy: ' + (altValue.length > 100 ? altValue.substring(0, 100) + '...' : altValue),
        recommended: test.recommended,
        scoreImpact: partialPenalty,
        notes: 'Using alternative/report-only header'
      });
      
    } else {
      if (test.missingPenalty < 0) {
        missing++;
        score += test.missingPenalty;
        
        results.push({
          name: test.name,
          key: test.key,
          description: test.description,
          status: 'missing',
          value: null,
          recommended: test.recommended,
          scoreImpact: test.missingPenalty,
          notes: null
        });
      } else {
        results.push({
          name: test.name,
          key: test.key,
          description: test.description,
          status: 'optional',
          value: null,
          recommended: test.recommended,
          scoreImpact: 'Optional',
          notes: 'Not required but recommended'
        });
      }
    }
  }
  
  // Cookie check
  const setCookie = headersObj['set-cookie'];
  if (setCookie) {
    const isHttps = finalUrl && finalUrl.startsWith('https://');
    const cookieLower = setCookie.toLowerCase();
    let cookieStatus = 'present';
    let cookieNotes = [];
    let cookieScore = 0;
    
    if (isHttps && !cookieLower.includes('secure')) {
      cookieScore += ADDITIONAL_CHECKS.cookies.missingSecurePenalty;
      cookieNotes.push('Missing Secure flag');
      cookieStatus = 'warning';
    }
    
    if (!cookieLower.includes('httponly')) cookieNotes.push('Consider HttpOnly flag');
    if (!cookieLower.includes('samesite')) cookieNotes.push('Consider SameSite attribute');
    
    if (cookieScore < 0) {
      score += cookieScore;
      warnings++;
    }
    
    results.push({
      name: 'Cookies',
      key: 'set-cookie',
      description: 'Secure cookie configuration',
      status: cookieStatus,
      value: setCookie.length > 100 ? setCookie.substring(0, 100) + '...' : setCookie,
      recommended: 'Secure; HttpOnly; SameSite=Strict',
      scoreImpact: cookieScore !== 0 ? cookieScore : 'Pass',
      notes: cookieNotes.length > 0 ? cookieNotes.join(', ') : null
    });
  }
  
  score = Math.max(0, score);
  const gradeInfo = calculateGrade(score);
  
  return {
    score,
    maxScore: 135,
    grade: gradeInfo.grade,
    gradeColor: gradeInfo.color,
    gradeLabel: gradeInfo.label,
    passed,
    warnings,
    missing,
    total: results.length,
    headers: results
  };
}

/**
 * Cloudflare Worker entry point
 */
export default {
  async fetch(request, env, ctx) {
    // CORS preflight
    if (request.method === 'OPTIONS') {
      return new Response(null, {
        headers: {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type',
          'Access-Control-Max-Age': '86400',
        },
      });
    }
    
    const url = new URL(request.url);
    const targetUrl = url.searchParams.get('url');
    
    if (!targetUrl) {
      return new Response(JSON.stringify({ 
        error: 'Missing url parameter',
        usage: 'GET /?url=https://example.com'
      }), {
        status: 400,
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': '*',
        },
      });
    }
    
    let normalizedUrl = targetUrl;
    if (!normalizedUrl.startsWith('http://') && !normalizedUrl.startsWith('https://')) {
      normalizedUrl = 'https://' + normalizedUrl;
    }
    
    try {
      const response = await fetch(normalizedUrl, {
        method: 'GET',
        redirect: 'follow',
        headers: {
          'User-Agent': 'Mozilla/5.0 (compatible; SecurityHeadersScanner/1.0)',
          'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
        }
      });
      
      const htmlBody = await response.text();
      const sriResult = checkSubresourceIntegrity(htmlBody);
      const redirectResult = await checkRedirection(targetUrl);
      const analysis = analyzeHeaders(response.headers, response.url, sriResult, redirectResult);
      
      const rawHeaders = {};
      response.headers.forEach((value, key) => {
        rawHeaders[key] = value;
      });
      
      return new Response(JSON.stringify({
        success: true,
        url: normalizedUrl,
        finalUrl: response.url,
        statusCode: response.status,
        rawHeaders: rawHeaders,
        ...analysis
      }), {
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': '*',
          'Cache-Control': 'public, max-age=300',
        },
      });
      
    } catch (error) {
      return new Response(JSON.stringify({
        success: false,
        error: 'Failed to fetch URL: ' + error.message,
        url: normalizedUrl
      }), {
        status: 500,
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': '*',
        },
      });
    }
  },
};

