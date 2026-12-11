import { isTestFile } from './parsers.mjs';

export function findStronglyConnectedComponents(files, connections) {
  const nodes = new Set();
  for (const f of files || []) {
    if (f && f.path) nodes.add(f.path);
  }
  const adj = new Map();
  for (const n of nodes) adj.set(n, new Set());

  for (const c of connections || []) {
    const src = typeof c.source === 'object' ? c.source.id : c.source;
    const tgt = typeof c.target === 'object' ? c.target.id : c.target;
    if (!src || !tgt || src === tgt) continue;
    if (!adj.has(src)) adj.set(src, new Set());
    if (!adj.has(tgt)) adj.set(tgt, new Set());
    adj.get(src).add(tgt);
  }

  let index = 0;
  const indices = new Map();
  const lowlink = new Map();
  const onStack = new Set();
  const stack = [];
  const sccs = [];

  function strongConnect(startNode) {
    const callStack = [];
    const enterNode = (node, parent) => {
      indices.set(node, index);
      lowlink.set(node, index);
      index += 1;
      stack.push(node);
      onStack.add(node);
      callStack.push({ v: node, neighbors: Array.from(adj.get(node) || []), idx: 0, parent });
    };

    enterNode(startNode, undefined);
    while (callStack.length > 0) {
      const frame = callStack[callStack.length - 1];
      if (frame.idx < frame.neighbors.length) {
        const w = frame.neighbors[frame.idx];
        frame.idx += 1;
        if (!indices.has(w)) {
          enterNode(w, frame.v);
        } else if (onStack.has(w)) {
          lowlink.set(frame.v, Math.min(lowlink.get(frame.v), indices.get(w)));
        }
      } else {
        callStack.pop();
        if (lowlink.get(frame.v) === indices.get(frame.v)) {
          const component = [];
          let w;
          do {
            w = stack.pop();
            onStack.delete(w);
            component.push(w);
          } while (w !== frame.v);
          if (component.length >= 2) {
            component.sort((a, b) => a.localeCompare(b));
            sccs.push(component);
          }
        }
        if (frame.parent !== undefined) {
          lowlink.set(frame.parent, Math.min(lowlink.get(frame.parent), lowlink.get(frame.v)));
        }
      }
    }
  }

  const sortedNodes = Array.from(adj.keys()).sort((a, b) => a.localeCompare(b));
  for (const node of sortedNodes) {
    if (!indices.has(node)) {
      strongConnect(node);
    }
  }

  sccs.sort((a, b) => a[0].localeCompare(b[0]));
  return sccs;
}

export function buildBlastIndex(connections, files) {
  const fileSet = new Set((files || []).map((f) => (typeof f === 'string' ? f : f.path)));
  const prodExportedTo = new Map();
  const testExportedTo = new Map();
  const importedFrom = new Map();
  const exportedProdFns = new Map();

  for (const c of connections || []) {
    const src = typeof c.source === 'object' ? c.source.id : c.source;
    const tgt = typeof c.target === 'object' ? c.target.id : c.target;
    if (!src || !tgt || src === tgt) continue;

    if (isTestFile(tgt)) {
      if (!testExportedTo.has(src)) testExportedTo.set(src, new Set());
      testExportedTo.get(src).add(tgt);
      continue;
    }

    if (!prodExportedTo.has(src)) prodExportedTo.set(src, new Set());
    prodExportedTo.get(src).add(tgt);
    if (!importedFrom.has(tgt)) importedFrom.set(tgt, new Set());
    importedFrom.get(tgt).add(src);
    if (!exportedProdFns.has(src)) exportedProdFns.set(src, new Set());
    if (c.fn) exportedProdFns.get(src).add(c.fn);
  }

  let connectedProdFiles = 0;
  for (const p of fileSet) {
    if (isTestFile(p)) continue;
    if (prodExportedTo.has(p) || importedFrom.has(p)) {
      connectedProdFiles += 1;
    }
  }

  return { fileSet, prodExportedTo, testExportedTo, importedFrom, exportedProdFns, connectedProdFiles };
}

export function calcBlast(fileId, connections, files, blastIndex = null) {
  const idx = blastIndex || buildBlastIndex(connections, files);
  const { fileSet, prodExportedTo, testExportedTo, importedFrom, exportedProdFns, connectedProdFiles } = idx;
  if (!fileId || !fileSet.has(fileId)) {
    return {
      score: 0,
      tier: 'low',
      directDependents: 0,
      transitiveDependents: 0,
      testDependents: 0,
      relativeFanInPct: 0,
      fnsUsed: 0,
      impactScore: 0,
      graphMapped: false,
      affected: [],
      transitive: [],
      testAffected: [],
      dependencies: [],
    };
  }

  const directDeps = prodExportedTo.has(fileId)
    ? Array.from(prodExportedTo.get(fileId)).sort((a, b) => a.localeCompare(b))
    : [];
  const testAffected = testExportedTo.has(fileId)
    ? Array.from(testExportedTo.get(fileId)).sort((a, b) => a.localeCompare(b))
    : [];

  const transitiveDepth = new Map();
  const queue = directDeps.map((f) => ({ file: f, depth: 1 }));
  const visited = new Set([fileId, ...directDeps]);

  while (queue.length > 0) {
    const item = queue.shift();
    if (item.depth > 3) continue;
    if (item.depth >= 2) {
      transitiveDepth.set(item.file, item.depth);
    }
    const nextDeps = prodExportedTo.get(item.file);
    if (!nextDeps) continue;
    for (const next of nextDeps) {
      if (!visited.has(next)) {
        visited.add(next);
        queue.push({ file: next, depth: item.depth + 1 });
      }
    }
  }

  let impactScore = directDeps.length;
  for (const depth of transitiveDepth.values()) {
    impactScore += 1 / depth;
  }

  const fnsUsed = exportedProdFns.has(fileId) ? exportedProdFns.get(fileId).size : 0;
  const absNorm = Math.min(1, Math.log2(1 + impactScore) / Math.log2(1 + 25));
  const relNorm = connectedProdFiles > 0 ? Math.min(1, directDeps.length / connectedProdFiles) : 0;
  const fnNorm = Math.min(1, Math.log2(1 + fnsUsed) / Math.log2(1 + 8));
  const score = Math.round(100 * (0.55 * absNorm + 0.30 * relNorm + 0.15 * fnNorm));

  let tier = 'low';
  if (score >= 75 || directDeps.length >= 8) tier = 'critical';
  else if (score >= 50 || directDeps.length >= 4) tier = 'high';
  else if (score >= 20 || directDeps.length >= 2) tier = 'medium';

  const dependencies = importedFrom.has(fileId)
    ? Array.from(importedFrom.get(fileId)).sort((a, b) => a.localeCompare(b))
    : [];

  return {
    score,
    tier,
    directDependents: directDeps.length,
    transitiveDependents: transitiveDepth.size,
    testDependents: testAffected.length,
    relativeFanInPct: connectedProdFiles > 0 ? Math.round((directDeps.length / connectedProdFiles) * 100) : 0,
    fnsUsed,
    impactScore: Math.round(impactScore * 10) / 10,
    graphMapped: true,
    affected: directDeps,
    transitive: Array.from(transitiveDepth.keys()).sort((a, b) => a.localeCompare(b)),
    testAffected,
    dependencies,
  };
}

function countIssueItems(issues, matcher) {
  let total = 0;
  for (const issue of issues || []) {
    if (!issue || !issue.title || !matcher(issue.title)) continue;
    if (Array.isArray(issue.items)) {
      total += issue.items.length;
    }
  }
  return total;
}

export function calcHealth(data) {
  if (!data) return { score: 0, grade: 'F' };
  const stats = data.stats || { files: 0, functions: 0, dead: 0, connections: 0 };
  let score = 100;

  const deadPct = stats.functions > 0 ? (stats.dead / stats.functions) * 100 : 0;
  score -= Math.min(20, deadPct);

  const circularCount = countIssueItems(data.issues, (t) => t.includes('Circular'));
  score -= Math.min(20, circularCount * 5);

  const godCount = countIssueItems(data.issues, (t) => t.includes('Large'));
  score -= Math.min(15, godCount * 3);

  const avgCoup = stats.files > 0 ? stats.connections / stats.files : 0;
  score -= Math.min(15, Math.max(0, avgCoup - 3) * 2);

  const highSec = (data.securityIssues || []).filter((i) => i && i.severity === 'high').length;
  score -= Math.min(20, highSec * 5);

  score = Math.max(0, Math.round(score));
  let grade = 'F';
  if (score >= 90) grade = 'A';
  else if (score >= 80) grade = 'B';
  else if (score >= 70) grade = 'C';
  else if (score >= 60) grade = 'D';
  return { score, grade };
}
