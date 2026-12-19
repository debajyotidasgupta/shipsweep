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
  return { keep: false, reason: isLikelyCommentedCode(raw.replace(/^(\/\/|\/\*|\*\/)/g, '')) ? 'dead-code' : BANNER_RE.test(raw.trim()) ? 'banner' : 'noise' };
}

/**
 * State-machine comment stripper for JS/TS/JSX/TSX/CSS/C-style files.
 * Preserves string literals, template literals, and URLs containing "//".
 */
export function cleanCStyleComments(code, options = {}) {
  const {
    keepDocstrings = true,
    keepTodos = true,
    stripComments = true,
    stripConsole = false,
    stripDebugger = true,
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
  let state = 'code'; // code | single | double | template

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
      if (ch === "'") state = 'code';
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
      if (ch === '"') state = 'code';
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

    // In code state
    if (ch === "'") {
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
    if (ch === '`') {
      state = 'template';
      out += ch;
      i++;
      continue;
    }

    // Single-line comment //
    if (stripComments && ch === '/' && next === '/') {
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
        // Trim trailing whitespace right before the removed comment on the same line
        out = out.replace(/[ \t]+$/, '');
      }
      continue;
    }

    // Block comment /* ... */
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
      }
      continue;
    }

    out += ch;
    i++;
  }

  let cleaned = out;

  if (stripDebugger) {
    cleaned = cleaned.replace(/^[ \t]*debugger\s*;?[ \t]*$/gm, () => {
      stats.removedDebugger++;
      return '';
    });
  }

  if (stripConsole) {
    // Only strip standalone single-line console.log/debug/info statements to remain safe
    cleaned = cleaned.replace(/^[ \t]*console\.(log|debug|info)\([^;\n]*\)\s*;?[ \t]*$/gm, () => {
      stats.removedConsole++;
      return '';
    });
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
