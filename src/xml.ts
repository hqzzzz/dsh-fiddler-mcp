/**
 * `<N>_m.xml` metadata parsing.
 *
 * The Python reference used `xml.etree.ElementTree` with a regex slice as a
 * recovery path for archives whose metadata is not well-formed on its own.
 * `@xmldom/xmldom` is lenient by default, so errors are collected instead of
 * thrown and the same recovery slice is attempted when the first pass yields
 * nothing usable.
 */

import { DOMParser, type Element } from '@xmldom/xmldom';

import { parseIsoTimestamp } from './text.js';

export interface SessionMeta {
  timers: Record<string, string>;
  flags: Record<string, string>;
  /**
   * `rel`  — SessionTimers are seconds since Fiddler started (legacy format).
   * `abs`  — timestamps are ISO-8601 and single-duration timers are plain ms
   *          (newer Fiddler).
   */
  timerMode: 'rel' | 'abs';
}

const EMPTY: SessionMeta = { timers: {}, flags: {}, timerMode: 'rel' };

/** Strip `{ns}` and `prefix:` from a DOM node name and lower-case it. */
function localName(name: string): string {
  const brace = name.lastIndexOf('}');
  const withoutNs = brace >= 0 ? name.slice(brace + 1) : name;
  const colon = withoutNs.indexOf(':');
  return (colon >= 0 ? withoutNs.slice(colon + 1) : withoutNs).toLowerCase();
}

/** Depth-first walk over elements, including the root (ET `iter()` semantics). */
function* elements(root: Element): Generator<Element> {
  yield root;
  const kids = root.children;
  for (let i = 0; i < kids.length; i += 1) {
    const child = kids.item(i);
    if (child) yield* elements(child);
  }
}

function collect(root: Element, timers: Record<string, string>, flags: Record<string, string>) {
  for (const el of elements(root)) {
    const tag = localName(el.tagName || el.nodeName || '');
    if (tag === 'sessiontimers') {
      const attrs = el.attributes;
      for (let i = 0; i < attrs.length; i += 1) {
        const attr = attrs.item(i);
        if (attr) timers[attr.name] = attr.value;
      }
    } else if (tag === 'sessionflag') {
      const attrs = el.attributes;
      const map: Record<string, string> = {};
      for (let i = 0; i < attrs.length; i += 1) {
        const attr = attrs.item(i);
        if (attr) map[attr.name] = attr.value;
      }
      const name = map.N ?? map.n ?? map.name;
      const value = map.V ?? map.v ?? map.value ?? '';
      if (name) flags[name] = value;
    }
  }
}

function parse(text: string, errors: string[]): Element | null {
  const parser = new DOMParser({
    onError: (level, message) => {
      errors.push(`${level}: ${message}`);
    },
  });
  try {
    const doc = parser.parseFromString(text, 'text/xml');
    const root = doc.documentElement;
    if (!root) return null;
    // xmldom reports a "parse error" document instead of throwing.
    if (localName(root.tagName || '') === 'parsererror') return null;
    return root;
  } catch {
    return null;
  }
}

/** Parse `<N>_m.xml` into timers, flags and the timer mode. Never throws. */
export function parseMeta(raw: Buffer): SessionMeta {
  let text = raw.toString('utf8');
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);

  const timers: Record<string, string> = {};
  const flags: Record<string, string> = {};

  const errors: string[] = [];
  let root = parse(text, errors);
  if (root) {
    collect(root, timers, flags);
  }
  if (!root || (Object.keys(timers).length === 0 && Object.keys(flags).length === 0)) {
    // Recovery path: pull the <Session>...</Session> block out of a file that
    // ElementTree would have rejected, and retry.
    const m = /<Session[^>]*>[\s\S]*?<\/Session>/.exec(text);
    if (m) {
      const retryErrors: string[] = [];
      const retryRoot = parse(m[0], retryErrors);
      if (retryRoot) collect(retryRoot, timers, flags);
    }
  }

  if (Object.keys(timers).length === 0 && Object.keys(flags).length === 0 && !root) {
    return EMPTY;
  }

  const timerMode = parseIsoTimestamp(timers.ClientConnected ?? '') !== null ? 'abs' : 'rel';
  return { timers, flags, timerMode };
}

/**
 * Per-session comments from the optional `_index.htm` table.
 *
 * The comment column is located from the header row containing "Comments"; any
 * trouble yields an empty map because this file is an enhancement only.
 */
export function parseIndexHtml(raw: Buffer): Map<number, string> {
  const text = raw.toString('utf8');
  const comments = new Map<number, string>();
  const rows = [...text.matchAll(/<tr[^>]*>([\s\S]*?)<\/tr>/gi)];
  let headerIdx: number | null = null;

  for (const row of rows) {
    const rowHtml = row[1] ?? '';
    const cells = [...rowHtml.matchAll(/<t[dh][^>]*>([\s\S]*?)<\/t[dh]>/gi)].map((c) => c[1] ?? '');
    if (cells.length === 0) continue;

    if (headerIdx === null) {
      for (let j = 0; j < cells.length; j += 1) {
        const plain = stripTags(cells[j] ?? '').trim().toLowerCase();
        if (plain.includes('comments')) {
          headerIdx = j;
          break;
        }
      }
      continue;
    }

    let num: number | null = null;
    const link = /raw\/(\d+)_/i.exec(rowHtml);
    if (link) {
      num = Number(link[1]);
    } else {
      const first = stripTags(cells[0] ?? '').trim();
      if (/^\d+$/.test(first)) num = Number(first);
    }
    if (num === null || headerIdx >= cells.length) continue;

    let value = stripTags(cells[headerIdx] ?? '').trim();
    value = value
      .replaceAll('&nbsp;', ' ')
      .replaceAll('&amp;', '&')
      .replaceAll('&lt;', '<')
      .replaceAll('&gt;', '>');
    if (value) comments.set(num, value);
  }
  return comments;
}

function stripTags(html: string): string {
  return html.replace(/<[^>]+>/g, '');
}
