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
  const memo = new Map();

  function match(globIndex, valueIndex) {
    const key = globIndex + ':' + valueIndex;
    if (memo.has(key)) return memo.get(key);

    let result;
    if (globIndex === glob.length) {
      result = valueIndex === candidate.length;
    } else if (glob[globIndex] === '*') {
      if (glob[globIndex + 1] === '*') {
        if (glob[globIndex + 2] === '/') {
          result = match(globIndex + 3, valueIndex);
          if (!result) {
            const slashIndex = candidate.indexOf('/', valueIndex);
            result = slashIndex > valueIndex && match(globIndex, slashIndex + 1);
          }
        } else {
          result =
            match(globIndex + 2, valueIndex) ||
            (valueIndex < candidate.length && match(globIndex, valueIndex + 1));
        }
      } else {
        result =
          match(globIndex + 1, valueIndex) ||
          (valueIndex < candidate.length &&
            candidate[valueIndex] !== '/' &&
            match(globIndex, valueIndex + 1));
      }
    } else if (glob[globIndex] === '?') {
      result =
        valueIndex < candidate.length &&
        candidate[valueIndex] !== '/' &&
        match(globIndex + 1, valueIndex + 1);
    } else {
      result =
        valueIndex < candidate.length &&
        glob[globIndex] === candidate[valueIndex] &&
        match(globIndex + 1, valueIndex + 1);
    }

    memo.set(key, result);
    return result;
  }

  return match(0, 0);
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
