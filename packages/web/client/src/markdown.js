// Tiny Markdown to AST parser. The renderer (Markdown.jsx) maps the AST to React
// elements, so no HTML string is ever built or injected. Raw HTML in the source is
// plain text, images degrade to their alt text, and link URLs pass an allowlist.

const SAFE_PROTOCOLS = new Set(['http:', 'https:', 'mailto:']);

/** Returns a safe href or null. Allows http(s), mailto, fragments and relative paths. */
export function safeUrl(raw) {
  const url = String(raw ?? '').trim();
  if (!url) return null;
  // Browsers drop tabs, CR and LF inside a scheme, so a scheme check must too.
  const compact = [...url].filter((c) => { const n = c.charCodeAt(0); return n > 32 && (n < 127 || n > 159); }).join('');
  const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(compact);
  if (scheme) return SAFE_PROTOCOLS.has(`${scheme[1].toLowerCase()}:`) ? url : null;
  if (compact.startsWith('//')) return null;
  return url;
}

export function parseInline(src) {
  const out = [];
  let buf = '';
  const flush = () => {
    if (buf) out.push({ t: 'text', text: buf });
    buf = '';
  };
  let i = 0;
  while (i < src.length) {
    const ch = src[i];
    if (ch === '\\' && i + 1 < src.length && /[\\`*_[\]()#+\-.!|<>~]/.test(src[i + 1])) {
      buf += src[i + 1];
      i += 2;
      continue;
    }
    if (ch === '`') {
      let ticks = 1;
      while (src[i + ticks] === '`') ticks++;
      const fence = '`'.repeat(ticks);
      const end = src.indexOf(fence, i + ticks);
      if (end > -1) {
        flush();
        out.push({ t: 'code', text: src.slice(i + ticks, end).replace(/^ (.*) $/, '$1') });
        i = end + ticks;
        continue;
      }
    }
    if (ch === '*' && src[i + 1] === '*') {
      const end = src.indexOf('**', i + 2);
      if (end > i + 2) {
        flush();
        out.push({ t: 'strong', children: parseInline(src.slice(i + 2, end)) });
        i = end + 2;
        continue;
      }
    }
    if (ch === '*' && src[i + 1] !== ' ') {
      const end = src.indexOf('*', i + 1);
      if (end > i + 1 && src[end - 1] !== ' ') {
        flush();
        out.push({ t: 'em', children: parseInline(src.slice(i + 1, end)) });
        i = end + 1;
        continue;
      }
    }
    if (ch === '[' || (ch === '!' && src[i + 1] === '[')) {
      const image = ch === '!';
      const open = image ? i + 1 : i;
      const m = /^\[([^\]]*)\]\(\s*([^)\s]+)(?:\s+"[^"]*")?\s*\)/.exec(src.slice(open));
      if (m) {
        flush();
        if (image) {
          out.push({ t: 'text', text: m[1] });
        } else {
          out.push({ t: 'link', href: safeUrl(m[2]), children: parseInline(m[1]) });
        }
        i = open + m[0].length;
        continue;
      }
    }
    const auto = ch === 'h' ? /^https?:\/\/[^\s<>()]+[^\s<>().,;:!?]/.exec(src.slice(i)) : null;
    if (auto && (i === 0 || /[\s(]/.test(src[i - 1]))) {
      flush();
      out.push({ t: 'link', href: safeUrl(auto[0]), children: [{ t: 'text', text: auto[0] }] });
      i += auto[0].length;
      continue;
    }
    buf += ch;
    i++;
  }
  flush();
  return out;
}

const splitRow = (line) => {
  let s = line.trim();
  if (s.startsWith('|')) s = s.slice(1);
  if (s.endsWith('|') && !s.endsWith('\\|')) s = s.slice(0, -1);
  return s.split(/(?<!\\)\|/).map((c) => c.trim().replace(/\\\|/g, '|'));
};
const isTableSep = (line) => /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(line) && line.includes('-');

const LIST_RE = /^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$/;

export function parseMarkdown(source) {
  // openchallengelist PROBLEM.md files start with a YAML metadata block. It is machine metadata, not prose.
  const text = String(source ?? '').replace(/\r\n?/g, '\n').replace(/^---\n[\s\S]*?\n---\n/, '');
  const lines = text.split('\n');
  const blocks = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      i++;
      continue;
    }
    const fence = /^\s*(`{3,}|~{3,})\s*([\w+-]*)/.exec(line);
    if (fence) {
      const marker = fence[1];
      const body = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith(marker)) body.push(lines[i++]);
      i++;
      blocks.push({ t: 'codeblock', lang: fence[2] || '', text: body.join('\n') });
      continue;
    }
    const heading = /^(#{1,6})\s+(.*?)\s*#*\s*$/.exec(line);
    if (heading) {
      blocks.push({ t: 'heading', level: heading[1].length, children: parseInline(heading[2]) });
      i++;
      continue;
    }
    if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(line)) {
      blocks.push({ t: 'hr' });
      i++;
      continue;
    }
    if (/^\s*>/.test(line)) {
      const body = [];
      while (i < lines.length && /^\s*>/.test(lines[i])) body.push(lines[i++].replace(/^\s*> ?/, ''));
      blocks.push({ t: 'blockquote', children: parseMarkdown(body.join('\n')) });
      continue;
    }
    if (line.includes('|') && i + 1 < lines.length && isTableSep(lines[i + 1])) {
      const head = splitRow(line).map(parseInline);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].trim() && lines[i].includes('|')) rows.push(splitRow(lines[i++]).map(parseInline));
      blocks.push({ t: 'table', head, rows });
      continue;
    }
    const li = LIST_RE.exec(line);
    if (li) {
      const ordered = /\d/.test(li[2]);
      const items = [];
      while (i < lines.length) {
        const m = LIST_RE.exec(lines[i]);
        if (m && m[1].length < 4 && /\d/.test(m[2]) === ordered) {
          items.push([m[3]]);
          i++;
        } else if (m && m[1].length >= 2 && items.length) {
          items[items.length - 1].push(lines[i++].trim());
        } else if (lines[i].trim() && /^\s{2,}\S/.test(lines[i]) && items.length) {
          items[items.length - 1].push(lines[i++].trim());
        } else break;
      }
      blocks.push({ t: 'list', ordered, items: items.map((parts) => parseInline(parts.join(' '))) });
      continue;
    }
    const para = [];
    while (i < lines.length && lines[i].trim() && !/^\s*(`{3,}|~{3,}|#{1,6}\s|>)/.test(lines[i]) && !LIST_RE.test(lines[i])) {
      para.push(lines[i++].trim());
    }
    if (!para.length) para.push(lines[i++]);
    blocks.push({ t: 'paragraph', children: parseInline(para.join(' ')) });
  }
  return blocks;
}
