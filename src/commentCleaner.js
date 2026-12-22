const C_DIRECTIVE_RE =
  /(@ts-(ignore|expect-error|nocheck|check)|eslint-(disable|enable)|prettier-ignore|biome-ignore|istanbul ignore|c8 ignore|v8 ignore|@license|@preserve|webpackChunkName|vite-ignore|@jsx|sourceMappingURL|nolint)/i;

const TODO_RE = /\b(TODO|FIXME|HACK|XXX|BUG)\b/;
const BANNER_RE = /^[\s/*#=\-_~*]{6,}$/;

const PY_DIRECTIVE_RE =
  /(#\s*(noqa|type:\s*ignore|pragma:|pylint:|mypy:|pyright:|fmt:|ruff:|nosec|coding[:=])|@license)/i;

function isLikelyCommentedCode(text) {
  const t = text.trim();
  if (!t || t.length < 4) return false;
  if (
    /^(const|let|var|function|return|import|export|if|for|while|switch|try|catch|await|class|def|from|elif|else|print|console\.|await)\b/.test(
      t
    )
  ) {
    return /[;(){}[\]=:>]/.test(t) || t.includes('(') || t.includes('=>');
  }
  if (/^[}\]);,]+$/.test(t)) return true;
  if (t.endsWith(';') && /[=()]/.test(t)) return true;
  return false;
}

function shouldKeepCStyleComment(raw, { keepDocstrings, keepTodos }) {
  if (raw.startsWith('/*!')) return { keep: true, reason: 'license' };
  if (raw.startsWith('/**') && keepDocstrings) return { keep: true, reason: 'docstring' };
  if (C_DIRECTIVE_RE.test(raw)) return { keep: true, reason: 'directive' };
  if (keepTodos && TODO_RE.test(raw)) return { keep: true, reason: 'todo' };
  return {
    keep: false,
    reason: isLikelyCommentedCode(raw.replace(/^(\/\/|\/\*|\*\/)/g, ''))
      ? 'dead-code'
      : BANNER_RE.test(raw.trim())
        ? 'banner'
        : 'noise',
  };
}

/**
 * Determine whether a `/` at index `i` can legally start a JS/TS regex literal
 * based on the preceding significant token in `out`.
 */
function canStartRegex(out) {
  const trimmed = out.trimEnd();
  if (!trimmed) return true;
  const last = trimmed[trimmed.length - 1];
  if ('=(,[!&|?:;{}~^+-*%<>'.includes(last)) return true;
  if (trimmed.endsWith('=>')) return true;
  const wordMatch = trimmed.match(/([A-Za-z_$][\w$]*)$/);
  if (wordMatch) {
    const kw = wordMatch[1];
    if (
      kw === 'return' ||
      kw === 'case' ||
      kw === 'throw' ||
      kw === 'else' ||
      kw === 'do' ||
      kw === 'in' ||
      kw === 'of' ||
      kw === 'typeof' ||
      kw === 'void' ||
      kw === 'delete' ||
      kw === 'await' ||
      kw === 'yield' ||
      kw === 'new'
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Safely strip standalone `debugger` or `console.log/debug/info` lines outside strings/templates,
 * skipping any line directly preceded by a braceless control-flow header (`if (...)`, `else`, etc.).
 */
function stripSafeStandaloneStatements(code, { stripDebugger, stripConsole }, stats) {
  const lines = code.split('\n');
  let inTemplate = false;
  let prevNonEmpty = '';
  const kept = [];

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    const trimmed = line.trim();

    // Track unescaped backticks conservatively so multiline template strings are never touched
    let backticks = 0;
    for (let k = 0; k < line.length; k++) {
      if (line[k] === '\\') { k++; continue; }
      if (line[k] === '`') backticks++;
    }

    const precededByBracelessFlow =
      /(?:\)|\belse|\bdo)\s*$/.test(prevNonEmpty) && !/[{;]\s*$/.test(prevNonEmpty);

    if (!inTemplate && !precededByBracelessFlow) {
      if (stripDebugger && /^[ \t]*debugger\s*;?[ \t]*$/.test(line)) {
        stats.removedDebugger++;
        continue;
      }
      if (stripConsole && /^[ \t]*console\.(log|debug|info)\([^;\n]*\)\s*;?[ \t]*$/.test(line)) {
        stats.removedConsole++;
        continue;
      }
    }

    if (backticks % 2 === 1) inTemplate = !inTemplate;
    kept.push(line);
    if (trimmed) prevNonEmpty = trimmed;
  }

  return kept.join('\n');
}

/**
 * Lexer-aware comment cleaner for JS/TS/JSX/TSX/CSS.
 * Preserves strings, template literals, regex literals, JSX expression comments (removed cleanly),
 * CSS unquoted URLs (CSS only strips block comments), directives, licenses, docstrings, and TODOs.
 */
export function cleanCStyleComments(code, options = {}) {
  const {
    keepDocstrings = true,
    keepTodos = true,
    stripComments = true,
    stripConsole = false,
    stripDebugger = true,
    isCss = false,
    isJsx = false,
  } = options;

  const stats = {
    removedComments: 0,
    keptDirectives: 0,
    keptDocstrings: 0,
    keptTodos: 0,
    removedDeadCodeComments: 0,
    removedDebugger: 0,
    removedConsole: 0,
  };

  if (!stripComments && !stripConsole && !stripDebugger) {
    return { code, stats };
  }

  let out = '';
  let i = 0;
  const len = code.length;
  let state = 'code'; // code | single | double | template | regex
  let inRegexClass = false;

  while (i < len) {
    const ch = code[i];
    const next = code[i + 1];

    if (state === 'single') {
      out += ch;
      if (ch === '\\' && i + 1 < len) {
        out += code[i + 1];
        i += 2;
        continue;
      }
      if (ch === "'" || ch === '\n') state = 'code';
      i++;
      continue;
    }

    if (state === 'double') {
      out += ch;
      if (ch === '\\' && i + 1 < len) {
        out += code[i + 1];
        i += 2;
        continue;
      }
      if (ch === '"' || ch === '\n') state = 'code';
      i++;
      continue;
    }

    if (state === 'template') {
      out += ch;
      if (ch === '\\' && i + 1 < len) {
        out += code[i + 1];
        i += 2;
        continue;
      }
      if (ch === '`') state = 'code';
      i++;
      continue;
    }

    if (state === 'regex') {
      out += ch;
      if (ch === '\\' && i + 1 < len) {
        out += code[i + 1];
        i += 2;
        continue;
      }
      if (ch === '[') inRegexClass = true;
      else if (ch === ']') inRegexClass = false;
      else if ((ch === '/' && !inRegexClass) || ch === '\n') {
        state = 'code';
        inRegexClass = false;
      }
      i++;
      continue;
    }

    // In code state
    // JSX text content apostrophe guard: in JSX files, skip `>` ... `<` text nodes containing apostrophes
    if (ch === "'") {
      // If JSX and preceded by a letter (e.g. "Don't"), treat as plain text apostrophe, not a string delimiter
      if (isJsx && i > 0 && /[A-Za-z]/.test(code[i - 1]) && i + 1 < len && /[A-Za-z]/.test(code[i + 1])) {
        out += ch;
        i++;
        continue;
      }
      state = 'single';
      out += ch;
      i++;
      continue;
    }
    if (ch === '"') {
      state = 'double';
      out += ch;
      i++;
      continue;
    }
    if (ch === '`' && !isCss) {
      state = 'template';
      out += ch;
      i++;
      continue;
    }

    // Single-line comment // (never strip // in CSS because url(https://...) is unquoted!)
    if (stripComments && !isCss && ch === '/' && next === '/') {
      const start = i;
      while (i < len && code[i] !== '\n') i++;
      const raw = code.slice(start, i);
      const decision = shouldKeepCStyleComment(raw, { keepDocstrings, keepTodos });
      if (decision.keep) {
        out += raw;
        if (decision.reason === 'directive' || decision.reason === 'license') stats.keptDirectives++;
        if (decision.reason === 'todo') stats.keptTodos++;
      } else {
        stats.removedComments++;
        if (decision.reason === 'dead-code') stats.removedDeadCodeComments++;
        out = out.replace(/[ \t]+$/, '');
      }
      continue;
    }

    // Block comment /* ... */ (including JSX `{/* ... */}`)
    if (stripComments && ch === '/' && next === '*') {
      const start = i;
      i += 2;
      while (i < len && !(code[i] === '*' && code[i + 1] === '/')) i++;
      i = Math.min(i + 2, len);
      const raw = code.slice(start, i);
      const decision = shouldKeepCStyleComment(raw, { keepDocstrings, keepTodos });
      if (decision.keep) {
        out += raw;
        if (decision.reason === 'docstring') stats.keptDocstrings++;
        else if (decision.reason === 'directive' || decision.reason === 'license') stats.keptDirectives++;
        else if (decision.reason === 'todo') stats.keptTodos++;
      } else {
        stats.removedComments++;
        if (decision.reason === 'dead-code') stats.removedDeadCodeComments++;
        // Check if this block comment was a JSX expression `{/* ... */}`
        const trimmedOut = out.trimEnd();
        const restTrim = code.slice(i).trimStart();
        if (trimmedOut.endsWith('{') && restTrim.startsWith('}')) {
          out = trimmedOut.slice(0, -1);
          const closePos = code.indexOf('}', i);
          if (closePos !== -1) i = closePos + 1;
        } else {
          // Preserve a single space if removing the block comment would merge two adjacent identifier tokens
          const prevChar = out.length ? out[out.length - 1] : '';
          const nextChar = i < len ? code[i] : '';
          if (/[A-Za-z0-9_$]/.test(prevChar) && /[A-Za-z0-9_$]/.test(nextChar)) {
            out += ' ';
          }
        }
      }
      continue;
    }

    // JS/TS Regex literal `/pattern/`
    if (!isCss && ch === '/' && next !== '/' && next !== '*' && canStartRegex(out)) {
      state = 'regex';
      inRegexClass = false;
      out += ch;
      i++;
      continue;
    }

    out += ch;
    i++;
  }

  let cleaned = out;
  if (!isCss && (stripDebugger || stripConsole)) {
    cleaned = stripSafeStandaloneStatements(cleaned, { stripDebugger, stripConsole }, stats);
  }

  // Collapse 3+ blank lines down to at most 2
  cleaned = cleaned.replace(/\n{3,}/g, '\n\n');

  return { code: cleaned, stats };
}

/**
 * Safe line-aware Python comment stripper.
 * Preserves shebangs, encoding declarations, directives (# noqa, # type: ignore), TODOs, and docstrings.
 */
export function cleanPythonComments(code, options = {}) {
  const { keepTodos = true, stripComments = true } = options;
  const stats = {
    removedComments: 0,
    keptDirectives: 0,
    keptDocstrings: 0,
    keptTodos: 0,
    removedDeadCodeComments: 0,
    removedDebugger: 0,
    removedConsole: 0,
  };

  if (!stripComments) return { code, stats };

  const lines = code.split('\n');
  const result = [];
  let inTriple = null; // '"""' or "'''"

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    if (idx === 0 && line.startsWith('#!')) {
      result.push(line);
      stats.keptDirectives++;
      continue;
    }

    let out = '';
    let i = 0;
    let quote = null;
    let removedOnLine = false;

    while (i < line.length) {
      if (inTriple) {
        if (line[i] === '\\' && i + 1 < line.length) {
          out += line[i] + line[i + 1];
          i += 2;
          continue;
        }
        if (line.slice(i, i + 3) === inTriple) {
          out += inTriple;
          i += 3;
          inTriple = null;
          stats.keptDocstrings++;
          continue;
        }
        out += line[i++];
        continue;
      }

      const tri = line.slice(i, i + 3);
      if (!quote && (tri === '"""' || tri === "'''")) {
        inTriple = tri;
        out += tri;
        i += 3;
        continue;
      }

      const ch = line[i];
      if (quote) {
        out += ch;
        if (ch === '\\' && i + 1 < line.length) {
          out += line[i + 1];
          i += 2;
          continue;
        }
        if (ch === quote) quote = null;
        i++;
        continue;
      }

      if (ch === '"' || ch === "'") {
        quote = ch;
        out += ch;
        i++;
        continue;
      }

      if (ch === '#') {
        const raw = line.slice(i);
        if (PY_DIRECTIVE_RE.test(raw)) {
          out += raw;
          stats.keptDirectives++;
        } else if (keepTodos && TODO_RE.test(raw)) {
          out += raw;
          stats.keptTodos++;
        } else {
          stats.removedComments++;
          if (isLikelyCommentedCode(raw.slice(1))) stats.removedDeadCodeComments++;
          out = out.replace(/[ \t]+$/, '');
          removedOnLine = true;
        }
        break;
      }

      out += ch;
      i++;
    }

    if (removedOnLine && out.trim() === '') {
      continue;
    }
    result.push(out);
  }

  return {
    code: result.join('\n').replace(/\n{3,}/g, '\n\n'),
    stats,
  };
}
