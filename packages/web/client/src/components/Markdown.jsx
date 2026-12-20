import { Fragment } from 'react';
import { parseMarkdown } from '../markdown.js';

function Inline({ nodes }) {
  return nodes.map((n, i) => {
    switch (n.t) {
      case 'text':
        return <Fragment key={i}>{n.text}</Fragment>;
      case 'code':
        return <code key={i}>{n.text}</code>;
      case 'strong':
        return <strong key={i}><Inline nodes={n.children} /></strong>;
      case 'em':
        return <em key={i}><Inline nodes={n.children} /></em>;
      case 'link': {
        if (!n.href) return <span key={i}><Inline nodes={n.children} /></span>;
        const external = /^https?:/i.test(n.href);
        return (
          <a key={i} href={n.href} {...(external ? { target: '_blank', rel: 'noopener noreferrer nofollow' } : {})}>
            <Inline nodes={n.children} />
          </a>
        );
      }
      default:
        return null;
    }
  });
}

function Block({ b }) {
  switch (b.t) {
    case 'heading': {
      const Tag = `h${Math.min(6, b.level + 1)}`;
      return <Tag><Inline nodes={b.children} /></Tag>;
    }
    case 'paragraph':
      return <p><Inline nodes={b.children} /></p>;
    case 'codeblock':
      return <pre className="md-code"><code>{b.text}</code></pre>;
    case 'hr':
      return <hr />;
    case 'blockquote':
      return <blockquote>{b.children.map((c, i) => <Block key={i} b={c} />)}</blockquote>;
    case 'list': {
      const Tag = b.ordered ? 'ol' : 'ul';
      return <Tag>{b.items.map((it, i) => <li key={i}><Inline nodes={it} /></li>)}</Tag>;
    }
    case 'table':
      return (
        <div className="table-wrap">
          <table className="md-table">
            <thead><tr>{b.head.map((c, i) => <th key={i}><Inline nodes={c} /></th>)}</tr></thead>
            <tbody>
              {b.rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j}><Inline nodes={c} /></td>)}</tr>)}
            </tbody>
          </table>
        </div>
      );
    default:
      return null;
  }
}

/** Renders untrusted Markdown as React elements only. Nothing is ever set as innerHTML. */
export default function Markdown({ source }) {
  return <div className="md" data-testid="markdown">{parseMarkdown(source).map((b, i) => <Block key={i} b={b} />)}</div>;
}
