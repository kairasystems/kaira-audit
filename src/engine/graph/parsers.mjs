import { createRequire } from 'node:module';
import { dirname, extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const __dirname = dirname(fileURLToPath(import.meta.url));
const VENDOR_ROOT = join(__dirname, '..', '..', '..', 'vendor');
const MAX_FILE_BYTES = 2 * 1024 * 1024;

const acorn = require(join(VENDOR_ROOT, 'acorn', 'acorn.min.js'));
const TreeSitter = require(join(VENDOR_ROOT, 'tree-sitter', 'tree-sitter.js'));

let babelModule = null;
function getBabel() {
  if (!babelModule) {
    babelModule = require(join(VENDOR_ROOT, 'babel', 'babel.min.js'));
  }
  return babelModule;
}

const CODE_EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.mts', '.cts',
  '.py', '.pyw', '.go', '.rs', '.java', '.kt', '.kts', '.scala',
  '.c', '.h', '.cpp', '.cc', '.cxx', '.hpp', '.hh', '.hxx', '.cs',
  '.rb', '.php', '.swift', '.lua', '.sh', '.bash', '.ex', '.exs',
  '.bas', '.cls', '.frm', '.vba', '.pas', '.pp', '.lpr', '.groovy', '.gvy',
  '.sc', '.hrl', '.lhs', '.fsi', '.mli', '.cljs', '.cljc', '.psd1',
]);

const INCLUDED_NON_CODE = new Set(['.json', '.yml', '.yaml', '.toml', '.md', '.markdown', '.html', '.htm']);

const EXT_TO_WASM = {
  '.ts': 'tree-sitter-typescript.wasm',
  '.mts': 'tree-sitter-typescript.wasm',
  '.cts': 'tree-sitter-typescript.wasm',
  '.tsx': 'tree-sitter-tsx.wasm',
  '.jsx': 'tree-sitter-javascript.wasm',
  '.js': 'tree-sitter-javascript.wasm',
  '.mjs': 'tree-sitter-javascript.wasm',
  '.cjs': 'tree-sitter-javascript.wasm',
  '.py': 'tree-sitter-python.wasm',
  '.pyw': 'tree-sitter-python.wasm',
  '.go': 'tree-sitter-go.wasm',
  '.rs': 'tree-sitter-rust.wasm',
  '.java': 'tree-sitter-java.wasm',
  '.c': 'tree-sitter-c.wasm',
  '.h': 'tree-sitter-c.wasm',
  '.cpp': 'tree-sitter-cpp.wasm',
  '.cc': 'tree-sitter-cpp.wasm',
  '.cxx': 'tree-sitter-cpp.wasm',
  '.hpp': 'tree-sitter-cpp.wasm',
  '.hh': 'tree-sitter-cpp.wasm',
  '.cs': 'tree-sitter-c_sharp.wasm',
  '.rb': 'tree-sitter-ruby.wasm',
  '.php': 'tree-sitter-php.wasm',
  '.swift': 'tree-sitter-swift.wasm',
  '.kt': 'tree-sitter-kotlin.wasm',
  '.kts': 'tree-sitter-kotlin.wasm',
  '.lua': 'tree-sitter-lua.wasm',
  '.scala': 'tree-sitter-scala.wasm',
  '.sh': 'tree-sitter-bash.wasm',
  '.bash': 'tree-sitter-bash.wasm',
  '.ex': 'tree-sitter-elixir.wasm',
  '.exs': 'tree-sitter-elixir.wasm',
};

let tsInitPromise = null;
let sharedTsParser = null;
const languageCache = new Map();

export async function initTreeSitter() {
  if (!tsInitPromise) {
    tsInitPromise = TreeSitter.init({
      locateFile: () => join(VENDOR_ROOT, 'tree-sitter', 'tree-sitter.wasm'),
    }).then(() => {
      sharedTsParser = new TreeSitter();
      return sharedTsParser;
    });
  }
  return tsInitPromise;
}

async function getLanguageForFile(filePath) {
  const ext = extname(filePath || '').toLowerCase();
  const wasmFile = EXT_TO_WASM[ext];
  if (!wasmFile) return null;
  if (languageCache.has(wasmFile)) return languageCache.get(wasmFile);
  await initTreeSitter();
  const lang = await TreeSitter.Language.load(join(VENDOR_ROOT, 'tree-sitter-wasms', wasmFile));
  languageCache.set(wasmFile, lang);
  return lang;
}

export function isCode(filename) {
  return CODE_EXTENSIONS.has(extname(filename || '').toLowerCase());
}

export function isIncluded(filename) {
  const ext = extname(filename || '').toLowerCase();
  return CODE_EXTENSIONS.has(ext) || INCLUDED_NON_CODE.has(ext);
}

export function isVBA(filePath) {
  const ext = extname(filePath || '').toLowerCase();
  return ext === '.bas' || ext === '.cls' || ext === '.frm' || ext === '.vba';
}

export function isOversized(sizeBytes) {
  return typeof sizeBytes === 'number' && sizeBytes > MAX_FILE_BYTES;
}

export function isTestFile(filePath) {
  const p = String(filePath || '').replace(/\\/g, '/');
  const lower = p.toLowerCase();
  if (/(^|\/)(tests?|specs?|__tests__|evals)\//.test(lower)) return true;
  if (/\.(test|spec|smoke)\.[a-z0-9]+$/.test(lower)) return true;
  if (/(^|\/)(test-[^/]+|[^/]+-test)\.[a-z0-9]+$/.test(lower)) return true;
  if (/_(test|spec)\.[a-z0-9]+$/.test(lower)) return true;
  if (/(^|\/)test_[^/]*\.py$/.test(lower)) return true;
  if (/(^|\/)conftest\.py$/.test(lower)) return true;
  if (/(^|\/)verify-[^/]+\.mjs$/.test(lower)) return true;
  if (/(Test|Tests|Spec)\.(java|kt|kts|scala|cs|groovy|swift)$/.test(p)) return true;
  return false;
}

function readQuotedLiteral(content, start, quote, allowMultiline) {
  let i = start + 1;
  while (i < content.length) {
    const ch = content[i];
    if (ch === '\\') {
      if (!allowMultiline && i + 1 < content.length && content[i + 1] === '\n') {
        return start + 1;
      }
      i += 2;
      continue;
    }
    if (ch === quote) {
      return i + 1;
    }
    if (!allowMultiline && ch === '\n') {
      return start + 1;
    }
    i += 1;
  }
  return start + 1;
}

function stripHashComments(content) {
  const out = [];
  let i = 0;
  let lastFlush = 0;
  while (i < content.length) {
    const ch = content[i];
    if (ch === '"' || ch === "'") {
      const triple = content.slice(i, i + 3);
      if (triple === '"""' || triple === "'''") {
        const closeIdx = content.indexOf(triple, i + 3);
        if (closeIdx >= 0) {
          i = closeIdx + 3;
          continue;
        }
      }
      const end = readQuotedLiteral(content, i, ch, false);
      i = end > i + 1 ? end : i + 1;
      continue;
    }
    if (ch === '#') {
      out.push(content.slice(lastFlush, i));
      while (i < content.length && content[i] !== '\n') {
        i += 1;
      }
      lastFlush = i;
      continue;
    }
    i += 1;
  }
  out.push(content.slice(lastFlush));
  return out.join('');
}

function stripCStyleComments(content) {
  const out = [];
  let i = 0;
  let lastFlush = 0;
  while (i < content.length) {
    const ch = content[i];
    if (ch === '`' || ch === '"' || ch === "'") {
      const end = readQuotedLiteral(content, i, ch, ch === '`');
      i = end > i + 1 ? end : i + 1;
      continue;
    }
    if (ch === '/' && i + 1 < content.length) {
      const next = content[i + 1];
      if (next === '/') {
        out.push(content.slice(lastFlush, i));
        let j = i;
        while (j < content.length && content[j] !== '\n') {
          j += 1;
        }
        out.push(' '.repeat(j - i));
        i = j;
        lastFlush = i;
        continue;
      }
      if (next === '*') {
        const closeIdx = content.indexOf('*/', i + 2);
        if (closeIdx >= 0) {
          out.push(content.slice(lastFlush, i));
          let blanked = '';
          for (let j = i; j < closeIdx + 2; j += 1) {
            blanked += content[j] === '\n' ? '\n' : ' ';
          }
          out.push(blanked);
          i = closeIdx + 2;
          lastFlush = i;
          continue;
        }
        i += 2;
        continue;
      }
    }
    i += 1;
  }
  out.push(content.slice(lastFlush));
  return out.join('');
}

export function stripCommentsAndPreserveLines(content, filePath) {
  if (!content) return '';
  const ext = extname(filePath || '').toLowerCase();
  if (ext === '.py' || ext === '.pyw' || ext === '.rb' || ext === '.sh' || ext === '.bash') {
    return stripHashComments(content);
  }
  return stripCStyleComments(content);
}

function parseWithAcorn(content) {
  const opts = { ecmaVersion: 'latest', locations: true, allowHashBang: true, allowReturnOutsideFunction: true };
  try {
    return acorn.parse(content, { ...opts, sourceType: 'module' });
  } catch {
    try {
      return acorn.parse(content, { ...opts, sourceType: 'script' });
    } catch {
      return null;
    }
  }
}

function walkAcorn(node, visit, parent = null, className = null) {
  if (!node || typeof node !== 'object') return;
  visit(node, parent, className);
  const nextClass =
    (node.type === 'ClassDeclaration' || node.type === 'ClassExpression') && node.id && node.id.name
      ? node.id.name
      : className;
  for (const key of Object.keys(node)) {
    if (key === 'loc' || key === 'start' || key === 'end') continue;
    const val = node[key];
    if (Array.isArray(val)) {
      for (const child of val) {
        if (child && typeof child.type === 'string') {
          walkAcorn(child, visit, node, nextClass);
        }
      }
    } else if (val && typeof val.type === 'string') {
      walkAcorn(val, visit, node, nextClass);
    }
  }
}

function extractJsWithAcorn(content, filePath) {
  const ast = parseWithAcorn(content);
  if (!ast) return null;
  const fns = [];
  const imports = [];

  walkAcorn(ast, (node, parent, className) => {
    if (node.type === 'ImportDeclaration' && node.source && typeof node.source.value === 'string') {
      imports.push(node.source.value);
      return;
    }
    if (
      (node.type === 'ExportNamedDeclaration' || node.type === 'ExportAllDeclaration') &&
      node.source &&
      typeof node.source.value === 'string'
    ) {
      imports.push(node.source.value);
      return;
    }
    if (
      node.type === 'CallExpression' &&
      node.callee &&
      node.callee.type === 'Identifier' &&
      node.callee.name === 'require' &&
      node.arguments &&
      node.arguments[0] &&
      node.arguments[0].type === 'Literal' &&
      typeof node.arguments[0].value === 'string'
    ) {
      imports.push(node.arguments[0].value);
      return;
    }

    if (node.type === 'FunctionDeclaration' && node.id && typeof node.id.name === 'string') {
      const isExported =
        parent && (parent.type === 'ExportNamedDeclaration' || parent.type === 'ExportDefaultDeclaration');
      fns.push({
        name: node.id.name,
        file: filePath,
        line: node.loc ? node.loc.start.line : 1,
        endLine: node.loc ? node.loc.end.line : 1,
        type: 'function',
        isTopLevel: !className,
        isExported: Boolean(isExported),
      });
    } else if (
      node.type === 'VariableDeclarator' &&
      node.id &&
      node.id.type === 'Identifier' &&
      typeof node.id.name === 'string' &&
      node.init &&
      (node.init.type === 'ArrowFunctionExpression' || node.init.type === 'FunctionExpression')
    ) {
      fns.push({
        name: node.id.name,
        file: filePath,
        line: node.loc ? node.loc.start.line : 1,
        endLine: node.loc ? node.loc.end.line : 1,
        type: 'function',
        isTopLevel: !className,
        isExported: false,
      });
    } else if (node.type === 'MethodDefinition' && node.key && node.key.type === 'Identifier') {
      const methodName = className ? `${className}.${node.key.name}` : node.key.name;
      fns.push({
        name: methodName,
        file: filePath,
        line: node.loc ? node.loc.start.line : 1,
        endLine: node.loc ? node.loc.end.line : 1,
        type: 'method',
        isTopLevel: false,
        isExported: false,
      });
    } else if (
      node.type === 'Property' &&
      node.value &&
      (node.value.type === 'FunctionExpression' || node.value.type === 'ArrowFunctionExpression') &&
      node.key &&
      node.key.type === 'Identifier' &&
      typeof node.key.name === 'string'
    ) {
      fns.push({
        name: node.key.name,
        file: filePath,
        line: node.loc ? node.loc.start.line : 1,
        endLine: node.loc ? node.loc.end.line : 1,
        type: 'method',
        isTopLevel: false,
        isExported: false,
      });
    }
  });

  return { fns, imports };
}

function unquote(text) {
  if (!text) return '';
  const trimmed = text.trim();
  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'"))) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function walkTreeSitter(node, filePath, fns, imports, className = null) {
  if (!node) return;
  const type = node.type;

  let nextClass = className;
  if (type === 'class_declaration' || type === 'class_definition') {
    const nameNode = node.childForFieldName('name');
    if (nameNode && nameNode.text) {
      nextClass = nameNode.text;
    }
  }

  if (
    type === 'function_declaration' ||
    type === 'function_definition' ||
    type === 'function_item' ||
    type === 'method_declaration' ||
    type === 'method_definition'
  ) {
    const nameNode = node.childForFieldName('name');
    if (nameNode && nameNode.text) {
      const rawName = nameNode.text;
      const fullName = nextClass && type !== 'function_declaration' ? `${nextClass}.${rawName}` : rawName;
      fns.push({
        name: fullName,
        file: filePath,
        line: node.startPosition.row + 1,
        endLine: node.endPosition.row + 1,
        type: nextClass ? 'method' : 'function',
        isTopLevel: !nextClass,
        isExported: node.parent ? node.parent.type === 'export_statement' : false,
      });
    }
  } else if (type === 'variable_declarator') {
    const nameNode = node.childForFieldName('name');
    const valueNode = node.childForFieldName('value');
    if (
      nameNode &&
      nameNode.type === 'identifier' &&
      valueNode &&
      (valueNode.type === 'arrow_function' || valueNode.type === 'function_expression' || valueNode.type === 'function')
    ) {
      fns.push({
        name: nameNode.text,
        file: filePath,
        line: node.startPosition.row + 1,
        endLine: node.endPosition.row + 1,
        type: 'function',
        isTopLevel: !nextClass,
        isExported: false,
      });
    }
  } else if (type === 'import_statement' || type === 'export_statement') {
    const sourceNode = node.childForFieldName('source');
    if (sourceNode && sourceNode.text) {
      imports.push(unquote(sourceNode.text));
    } else if (type === 'import_statement') {
      for (let i = 0; i < node.namedChildCount; i++) {
        const child = node.namedChild(i);
        if (child && (child.type === 'dotted_name' || child.type === 'aliased_import')) {
          const target = child.type === 'aliased_import' ? child.childForFieldName('name') : child;
          if (target && target.text) imports.push(target.text);
        }
      }
    }
  } else if (type === 'import_from_statement') {
    const modNode = node.childForFieldName('module_name');
    if (modNode && modNode.text) {
      imports.push(modNode.text);
    }
  }

  for (let i = 0; i < node.namedChildCount; i++) {
    walkTreeSitter(node.namedChild(i), filePath, fns, imports, nextClass);
  }
}

async function parseWithTreeSitter(content, filePath) {
  const lang = await getLanguageForFile(filePath);
  if (!lang) return null;
  const parser = await initTreeSitter();
  parser.setLanguage(lang);
  const tree = parser.parse(content);
  const fns = [];
  const imports = [];
  try {
    walkTreeSitter(tree.rootNode, filePath, fns, imports, null);
  } finally {
    tree.delete();
  }
  return { fns, imports };
}

function tryBabelTranspile(content, filePath) {
  try {
    const babel = getBabel();
    const res = babel.transform(content, {
      filename: filePath,
      presets: ['typescript', 'react'],
      sourceType: 'module',
    });
    return res && res.code ? res.code : null;
  } catch {
    return null;
  }
}

export async function parseFile(content, filePath) {
  const ext = extname(filePath || '').toLowerCase();
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs') {
    const acornRes = extractJsWithAcorn(content, filePath);
    if (acornRes) return acornRes;
  }
  const tsRes = await parseWithTreeSitter(content, filePath);
  if (tsRes) return tsRes;
  if (ext === '.jsx' || ext === '.tsx' || ext === '.ts') {
    const transpiled = tryBabelTranspile(content, filePath);
    if (transpiled) {
      const fallback = extractJsWithAcorn(transpiled, filePath);
      if (fallback) return fallback;
    }
  }
  return { fns: [], imports: [] };
}

export async function extractFunctions(content, filePath) {
  const parsed = await parseFile(content, filePath);
  return parsed.fns;
}

export async function extractImports(content, filePath) {
  const parsed = await parseFile(content, filePath);
  return parsed.imports;
}

export function buildFunctionNameIndex(fnNames) {
  const exact = new Set();
  const byBase = Object.create(null);
  for (const fn of fnNames || []) {
    if (typeof fn !== 'string' || fn.length === 0) continue;
    exact.add(fn);
    const dotIdx = fn.lastIndexOf('.');
    if (dotIdx > 0 && dotIdx < fn.length - 1) {
      const base = fn.slice(dotIdx + 1);
      if (!byBase[base]) byBase[base] = [];
      byBase[base].push(fn);
    }
  }
  return { exact, byBase };
}

export function findCalls(content, fnNames, filePath) {
  const counts = Object.create(null);
  if (!content) return counts;
  const index = buildFunctionNameIndex(fnNames);
  if (index.exact.size === 0) return counts;
  const stripped = stripCommentsAndPreserveLines(content, filePath);
  const callRe = /\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g;
  let match;
  while ((match = callRe.exec(stripped)) !== null) {
    const ident = match[1];
    if (index.exact.has(ident)) {
      counts[ident] = (counts[ident] || 0) + 1;
    }
    if (index.byBase[ident]) {
      for (const qualified of index.byBase[ident]) {
        counts[qualified] = (counts[qualified] || 0) + 1;
      }
    }
  }
  return counts;
}
