import test from 'node:test';
import assert from 'node:assert/strict';
import { parseMarkdown, parseInline, safeUrl } from '../src/markdown.js';

const flat = (nodes) => JSON.stringify(nodes);

test('safeUrl allows http(s), mailto, fragments and relative paths', () => {
  for (const u of ['https://example.com/a?b=1', 'http://x.test', 'mailto:a@b.co', '#/agents', './skill.md', '/proofyard/skill.md', 'skill.md']) {
    assert.equal(safeUrl(u), u);
  }
});

test('safeUrl rejects script-capable and obfuscated schemes', () => {
  for (const u of ['javascript:alert(1)', 'JaVaScRiPt:alert(1)', ' javascript:alert(1)', 'java\tscript:alert(1)', 'java\nscript:alert(1)', 'data:text/html,<script>1</script>', 'vbscript:x', 'file:///etc/passwd', '//evil.test/x', '', null]) {
    assert.equal(safeUrl(u), null, String(u));
  }
});

test('links with unsafe hrefs get a null href', () => {
  const [link] = parseInline('[x](javascript:alert(1))');
  assert.equal(link.t, 'link');
  assert.equal(link.href, null);
});

test('raw HTML stays text, never an element node', () => {
  const blocks = parseMarkdown('<script>alert(1)</script>\n\n<img src=x onerror=alert(1)>');
  assert.equal(blocks.length, 2);
  for (const b of blocks) {
    assert.equal(b.t, 'paragraph');
    assert.ok(b.children.every((n) => n.t === 'text'));
  }
  assert.match(flat(blocks), /<script>alert\(1\)<\/script>/);
});

test('images degrade to alt text', () => {
  const nodes = parseInline('![alt text](https://x.test/a.png)');
  assert.deepEqual(nodes, [{ t: 'text', text: 'alt text' }]);
});

test('headings, lists, code fences, tables and blockquotes', () => {
  const md = ['# Title', '', 'Intro with `code` and **bold** and *em*.', '', '- one', '- two', '', '1. a', '2. b', '', '```rust', 'fn main() {}', '```', '', '| A | B |', '|---|---|', '| 1 | 2 |', '', '> quote', '', '---'].join('\n');
  const b = parseMarkdown(md);
  assert.deepEqual(b.map((x) => x.t), ['heading', 'paragraph', 'list', 'list', 'codeblock', 'table', 'blockquote', 'hr']);
  assert.equal(b[0].level, 1);
  assert.equal(b[2].ordered, false);
  assert.equal(b[3].ordered, true);
  assert.equal(b[4].text, 'fn main() {}');
  assert.equal(b[4].lang, 'rust');
  assert.equal(b[5].rows.length, 1);
});

test('code fence content is never parsed', () => {
  const [b] = parseMarkdown('```\n<script>x</script> **not bold**\n```');
  assert.equal(b.t, 'codeblock');
  assert.equal(b.text, '<script>x</script> **not bold**');
});

test('an unterminated fence does not hang or lose text', () => {
  const [b] = parseMarkdown('```\nopen forever');
  assert.equal(b.t, 'codeblock');
  assert.equal(b.text, 'open forever');
});

test('pathological input terminates', () => {
  const evil = '*'.repeat(5000) + '[' .repeat(5000) + '`'.repeat(5000) + '\n' + '> '.repeat(500) + '|'.repeat(5000);
  const start = Date.now();
  parseMarkdown(evil);
  assert.ok(Date.now() - start < 2000);
});

test('autolinks bare http URLs only', () => {
  const nodes = parseInline('see https://example.com/x, and javascript:alert(1)');
  assert.ok(nodes.some((n) => n.t === 'link' && n.href === 'https://example.com/x'));
  assert.ok(!nodes.some((n) => n.t === 'link' && /javascript/.test(n.href ?? '')));
});

test('a leading YAML metadata block is dropped, a later hr is kept', () => {
  const blocks = parseMarkdown('---\nname: x\ntitle: y\n---\n# Heading\n\ntext\n\n---\n\nmore');
  assert.deepEqual(blocks.map((b) => b.t), ['heading', 'paragraph', 'hr', 'paragraph']);
});
