// HTML to plain text (for search, snippets and HTML-only mail) and snippet helpers.
// Regex based: cheap enough for the inbound CPU budget, and good enough for indexing.

const NAMED: Record<string, string> = {
  nbsp: ' ', amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", copy: '©', reg: '®', trade: '™',
  hellip: '…', mdash: '—', ndash: '–', lsquo: '‘', rsquo: '’', ldquo: '“', rdquo: '”', bull: '•',
  middot: '·', euro: '€', pound: '£', yen: '¥', cent: '¢', deg: '°', times: '×', laquo: '«', raquo: '»',
  zwnj: '', zwj: '', shy: '',
};

export function decodeEntities(text: string): string {
  return text.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e: string) => {
    if (e[0] === '#') {
      const code = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      try {
        return code > 0 && code < 0x110000 ? String.fromCodePoint(code) : '';
      } catch {
        return '';
      }
    }
    return NAMED[e.toLowerCase()] ?? m;
  });
}

// Elements a mail client doesn't show: the hidden attribute, or an inline style that hides them.
// Text inside them would otherwise reach search, snippets and AI agents but never the reader.
const VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr']);
function isHidden(attrs: string): boolean {
  if (/(?:^|\s)hidden(?:\s|=|\/|$)/i.test(attrs.replace(/=\s*("[^"]*"|'[^']*'|[^\s>]+)/g, '='))) return true;
  const m = /\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
  if (!m) return false;
  const s = decodeEntities(m[1] ?? m[2] ?? m[3] ?? '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\s+/g, '')
    .toLowerCase();
  const zero = (prop: string) => new RegExp(`(?:^|;)${prop}:0(?:\\.0*)?[a-z%]*(?:!important)?(?:;|$)`).test(s);
  return /(?:^|;)display:none/.test(s) || /(?:^|;)visibility:hidden/.test(s) || zero('opacity') || zero('font-size') || (zero('max-height') && s.includes('overflow:hidden'));
}

// Removes hidden elements with everything inside them, counting nested tags of the same name. An
// unclosed hidden element hides the rest of the document, as it would in a browser.
export function dropHidden(html: string): string {
  const open = /<([a-z][a-z0-9-]*)\b([^>]*)>/gi;
  let out = '';
  let pos = 0;
  let m: RegExpExecArray | null;
  while ((m = open.exec(html))) {
    if (!isHidden(m[2])) continue;
    out += html.slice(pos, m.index);
    let end = open.lastIndex;
    if (!VOID.has(m[1].toLowerCase()) && !m[0].endsWith('/>')) {
      const tags = new RegExp(`<(/?)${m[1]}\\b[^>]*>`, 'gi');
      tags.lastIndex = open.lastIndex;
      let depth = 1;
      end = html.length;
      let t: RegExpExecArray | null;
      while ((t = tags.exec(html))) {
        if (t[1]) depth--;
        else if (!t[0].endsWith('/>')) depth++;
        if (depth === 0) {
          end = tags.lastIndex;
          break;
        }
      }
    }
    pos = end;
    open.lastIndex = end;
  }
  return out + html.slice(pos);
}

export function htmlToText(html: string): string {
  return decodeEntities(
    dropHidden(html)
      .replace(/<(head|style|script|title|noscript|template)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, ' ')
      .replace(/<!--[\s\S]*?-->/g, ' ')
      .replace(/<br\s*\/?>/gi, '\n')
      .replace(/<li\b[^>]*>/gi, '\n• ')
      .replace(/<\/(p|div|tr|ul|ol|table|h[1-6]|blockquote|section|article|header|footer)\s*>/gi, '\n')
      .replace(/<(p|div|tr|table|h[1-6]|blockquote|section|article|header|footer)\b[^>]*>/gi, '\n')
      .replace(/<\/t[dh]\s*>/gi, ' ')
      .replace(/<[^>]+>/g, ''),
  )
    .replace(/[ \t\f\v\u00a0\u200b]+/g, ' ')
    .replace(/ *\n */g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

// A one-line preview: drops quoted replies and signature separators, collapses whitespace.
export function makeSnippet(text: string, max = 180): string {
  const lines: string[] = [];
  for (const line of text.split('\n')) {
    const t = line.trim();
    if (t.startsWith('>')) continue;
    if (/^On .+wrote:$/i.test(t) || /^-{2,}\s*$/.test(t) || /^_{5,}$/.test(t)) break;
    if (t) lines.push(t);
    if (lines.join(' ').length > max) break;
  }
  const s = lines.join(' ').replace(/\s+/g, ' ').trim();
  return s.length > max ? s.slice(0, max - 1).trimEnd() + '…' : s;
}

export function escapeHtml(text: string): string {
  return text.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
}

// Plain text to simple HTML (used when composing from text, e.g. auto-replies).
export function textToHtml(text: string): string {
  return escapeHtml(text)
    .split(/\n{2,}/)
    .map((p) => `<p>${p.replace(/\n/g, '<br>')}</p>`)
    .join('');
}
