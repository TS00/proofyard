// Cheap pre-gate run on the droplet. The runner re-runs the authoritative gate,
// so this only has to reject the obviously invalid without waking Spark.

const CHAR_LITERAL = /'(?:\\[^'\n]{1,10}|[^\\'\n])'/y;
const RAW_STRING = /r(#*)"/y;
const MAX_VIOLATIONS = 20;

/**
 * Strips comments and, in a second view, blanks string contents.
 * Newlines are preserved so offsets map to line numbers.
 */
export function lex(source, lang) {
  const text = lang === 'c' ? source.replace(/\\\r?\n/g, '') : source;
  let kept = '';
  let blank = '';
  const n = text.length;
  let i = 0;
  const both = (s) => {
    kept += s;
    blank += s;
  };
  const newlines = (s) => s.replace(/[^\n]/g, '');
  while (i < n) {
    const c = text[i];
    const d = text[i + 1];
    if (c === '/' && d === '/') {
      while (i < n && text[i] !== '\n') i++;
      continue;
    }
    if (c === '/' && d === '*') {
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (lang === 'rust' && text[i] === '/' && text[i + 1] === '*') {
          depth++;
          i += 2;
        } else if (text[i] === '*' && text[i + 1] === '/') {
          depth--;
          i += 2;
        } else {
          if (text[i] === '\n') both('\n');
          i++;
        }
      }
      both(' ');
      continue;
    }
    if (lang === 'rust' && c === 'r' && !/[A-Za-z0-9_]/.test(text[i - 1] ?? '')) {
      RAW_STRING.lastIndex = i;
      const m = RAW_STRING.exec(text);
      if (m) {
        const close = `"${m[1]}`;
        const start = i + m[0].length;
        const end = text.indexOf(close, start);
        const stop = end < 0 ? n : end + close.length;
        const literal = text.slice(i, stop);
        kept += literal;
        blank += `""${newlines(literal)}`;
        i = stop;
        continue;
      }
    }
    if (c === '"') {
      let j = i + 1;
      while (j < n && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      const literal = text.slice(i, Math.min(j + 1, n));
      kept += literal;
      blank += `""${newlines(literal)}`;
      i = Math.min(j + 1, n);
      continue;
    }
    if (c === "'") {
      CHAR_LITERAL.lastIndex = i;
      const m = CHAR_LITERAL.exec(text);
      if (m) {
        kept += m[0];
        blank += "''";
        i += m[0].length;
        continue;
      }
    }
    both(c);
    i++;
  }
  return { kept, blank };
}

function lineOf(text, index) {
  let line = 1;
  for (let i = 0; i < index; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

/** Compiles a challenge's `gate` config; patterns are regex sources with the `mu` flags. */
export function compileGate(gate) {
  const banned = (gate?.banned ?? []).map((rule) => ({
    label: rule.label ?? rule.pattern,
    reason: rule.reason ?? `uses banned construct ${rule.label ?? rule.pattern}`,
    regex: new RegExp(rule.pattern, 'mu'),
  }));
  return {
    lang: gate?.lang === 'c' ? 'c' : 'rust',
    banned,
    includeAllowlist: gate?.include_allowlist ?? null,
  };
}

/** Returns `{ok, violations: [{rule, line, message}]}` for one file's source. */
export function runPreGate(compiled, path, source) {
  const violations = [];
  const { kept, blank } = lex(source, compiled.lang);
  for (const rule of compiled.banned) {
    const m = rule.regex.exec(blank);
    if (m && violations.length < MAX_VIOLATIONS) {
      violations.push({ path, rule: rule.label, line: lineOf(blank, m.index), message: rule.reason });
    }
  }
  if (compiled.lang === 'c' && compiled.includeAllowlist) {
    const include = /^[ \t]*#[ \t]*include\b(.*)$/gmu;
    for (const m of kept.matchAll(include)) {
      const arg = m[1].trim();
      if (!compiled.includeAllowlist.includes(arg) && violations.length < MAX_VIOLATIONS) {
        violations.push({
          path,
          rule: '#include',
          line: lineOf(kept, m.index),
          message: `#include ${arg} is not allowed (allowed: ${compiled.includeAllowlist.join(' ')})`,
        });
      }
    }
  }
  return { ok: violations.length === 0, violations };
}

/**
 * Pre-gate for one submission: the challenge's own `gate.mjs` when it ships one, otherwise the
 * built-in regex rules. Returns violations `[{path, rule, line?, message}]`; empty means pass.
 */
export function preGateViolations(challenge, files) {
  if (challenge.preGate) {
    let result;
    try {
      result = challenge.preGate(Object.fromEntries(challenge.allowlist.map(({ path }) => [path, files[path]])));
    } catch (e) {
      return [{ path: challenge.allowlist[0].path, rule: 'gate_error', message: `the pre-gate could not process this file: ${String(e.message).slice(0, 120)}` }];
    }
    if (result.ok) return [];
    const failed = result.checks?.find((c) => !c.ok);
    return [{ path: challenge.allowlist[0].path, rule: failed?.id ?? 'gate', message: String(result.reason ?? 'rejected by the pre-gate').slice(0, 300) }];
  }
  return challenge.allowlist.flatMap(({ path }) => runPreGate(challenge.compiledGate, path, files[path]).violations);
}
