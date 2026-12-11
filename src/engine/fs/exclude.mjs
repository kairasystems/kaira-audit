export function normalizeExcludePath(value) {
  return (value || '').replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/{2,}/g, '/');
}

export function parseExcludePatterns(input) {
  const seen = new Set();
  const rawList = Array.isArray(input) ? input.join('\n') : (input || '');
  return rawList
    .split(/\r?\n|,/)
    .map((item) => normalizeExcludePath(item.trim()).replace(/\/$/, ''))
    .filter((item) => {
      if (!item || seen.has(item.toLowerCase())) return false;
      seen.add(item.toLowerCase());
      return true;
    });
}

export function globMatches(pattern, value) {
  const glob = normalizeExcludePath(pattern).toLowerCase();
  const candidate = normalizeExcludePath(value).toLowerCase();
  const m = glob.length;
  const n = candidate.length;
  if (m > 1024 || n > 4096) return false;

  const starIdx = glob.indexOf('*');
  const qIdx = glob.indexOf('?');
  if (starIdx === -1 && qIdx === -1) return glob === candidate;
  const firstWild = starIdx === -1 ? qIdx : qIdx === -1 ? starIdx : Math.min(starIdx, qIdx);
  if (firstWild > 0 && candidate.slice(0, firstWild) !== glob.slice(0, firstWild)) return false;

  const stride = n + 1;
  const dp = new Uint8Array(4 * stride);
  dp[(m & 3) * stride + n] = 1;

  const nextSlash = new Int32Array(n + 1);
  let lastSlash = -1;
  nextSlash[n] = -1;
  for (let j = n - 1; j >= 0; j -= 1) {
    if (candidate[j] === '/') lastSlash = j;
    nextSlash[j] = lastSlash;
  }

  for (let i = m - 1; i >= 0; i -= 1) {
    const g0 = glob[i];
    const g1 = glob[i + 1];
    const g2 = glob[i + 2];
    const row = (i & 3) * stride;
    const row1 = ((i + 1) & 3) * stride;
    const row2 = ((i + 2) & 3) * stride;
    const row3 = ((i + 3) & 3) * stride;
    dp.fill(0, row, row + stride);
    for (let j = n; j >= 0; j -= 1) {
      let result = false;
      if (g0 === '*') {
        if (g1 === '*') {
          if (g2 === '/') {
            result = dp[row3 + j] === 1;
            if (!result && j < n) {
              const slashIdx = nextSlash[j];
              if (slashIdx > j) {
                result = dp[row + slashIdx + 1] === 1;
              }
            }
          } else {
            result = dp[row2 + j] === 1 || (j < n && dp[row + j + 1] === 1);
          }
        } else {
          result = dp[row1 + j] === 1 || (j < n && candidate[j] !== '/' && dp[row + j + 1] === 1);
        }
      } else if (g0 === '?') {
        result = j < n && candidate[j] !== '/' && dp[row1 + j + 1] === 1;
      } else {
        result = j < n && g0 === candidate[j] && dp[row1 + j + 1] === 1;
      }
      if (result) dp[row + j] = 1;
    }
  }

  return dp[0] === 1;
}

export function compileExcludePatterns(input) {
  if (Array.isArray(input)) {
    const out = [];
    const seen = new Set();
    const strings = [];
    for (const item of input) {
      if (typeof item === 'string') {
        strings.push(item);
      } else if (item && typeof item === 'object' && typeof item.lower === 'string' && typeof item.useGlob === 'boolean') {
        if (!seen.has(item.lower)) {
          seen.add(item.lower);
          out.push(item);
        }
      }
    }
    if (strings.length > 0) {
      for (const compiled of compileExcludePatterns(strings.join('\n'))) {
        if (!seen.has(compiled.lower)) {
          seen.add(compiled.lower);
          out.push(compiled);
        }
      }
    }
    return out;
  }
  return parseExcludePatterns(input).map((pattern) => {
    const lower = pattern.toLowerCase();
    const hasGlob = pattern.includes('*') || pattern.includes('?');
    const hasPath = pattern.includes('/');
    return {
      raw: pattern,
      lower,
      useGlob: hasGlob || hasPath,
    };
  });
}

export function matchesExcludePattern(compiledPatterns, filePath, name) {
  if (!compiledPatterns || !compiledPatterns.length) return false;
  const normalizedPath = normalizeExcludePath(filePath || name).replace(/\/$/, '');
  const lowerPath = normalizedPath.toLowerCase();
  const lowerName = (name || normalizedPath.split('/').pop() || '').toLowerCase();
  const lowerPathWithSlash = lowerPath ? lowerPath + '/' : '';
  const segments = lowerPath.split('/').filter(Boolean);
  return compiledPatterns.some((pattern) => {
    if (!pattern.useGlob) {
      return lowerName === pattern.lower || segments.includes(pattern.lower);
    }
    return (
      globMatches(pattern.lower, lowerPath) ||
      globMatches(pattern.lower, lowerPathWithSlash) ||
      globMatches(pattern.lower, lowerName)
    );
  });
}
