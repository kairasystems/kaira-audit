import { analyzeRepository } from '../graph/analyzer.mjs';

function mapSeverityToLevel(severity) {
  if (severity === 'high' || severity === 'critical') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

export const graphAstAdapter = {
  id: 'graph-ast',
  kind: 'builtin',
  profiles: ['fast', 'deep', 'forensics'],
  isEligible() {
    return true;
  },
  async run(context = {}) {
    const repoRoot = context.repoRoot || process.cwd();
    const analysis = await analyzeRepository(repoRoot, {
      excludePatterns: context.excludePatterns || [],
      archetypes: context.archetypes,
    });

    const findings = [];

    for (const sec of analysis.securityIssues) {
      findings.push({
        adapterId: 'graph-ast',
        ruleId: sec.ruleId,
        level: mapSeverityToLevel(sec.severity),
        message: `${sec.title}: ${sec.desc}`,
        path: sec.path,
        line: sec.line || 1,
        category: sec.category || 'security',
      });
    }

    for (const cycle of analysis.cycles) {
      findings.push({
        adapterId: 'graph-ast',
        ruleId: 'graph-ast/circular-dependency',
        level: 'warning',
        message: `Circular dependency cycle (${cycle.length} files): ${cycle.join(' -> ')}`,
        path: cycle[0],
        line: 1,
        category: 'architecture',
      });
    }

    for (const lv of analysis.layerViolations) {
      findings.push({
        adapterId: 'graph-ast',
        ruleId: 'graph-ast/layer-violation',
        level: 'warning',
        message: `Layer violation (${lv.fromLayer} -> ${lv.toLayer}): ${lv.suggestion}`,
        path: lv.from,
        line: 1,
        category: 'architecture',
      });
    }

    return {
      graph: analysis.graph,
      analysis,
      findings,
      notifications: [],
    };
  },
};
