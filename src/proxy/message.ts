import { StringDecoder } from 'node:string_decoder';
import { stripVTControlCharacters } from 'node:util';
import type { JsonRpcMessage } from '../types.js';

/** The longest message, in characters, that is held while its end has not arrived yet. */
export const MAX_LINE = 32 * 1024 * 1024;

/**
 * MCP stdio transport uses newline-delimited JSON-RPC messages.
 * This handles parsing and serialization. After a line over the limit nothing more is read: which call it
 * answered cannot be known, so `tooLong` has to end the connection.
 */
export class MessageParser {
  private buffer = '';
  private over = false;
  private decoder = new StringDecoder('utf8'); // a chunk can end in the middle of a character

  constructor(private callback: (msg: JsonRpcMessage, length: number) => void, private tooLong: () => void, private max = MAX_LINE) {}

  feed(chunk: Buffer): void {
    if (this.over) return;
    const parts = this.decoder.write(chunk).split('\n');
    for (let i = 0; i < parts.length; i++) {
      this.buffer += parts[i];
      if (this.buffer.length > this.max) {
        this.over = true;
        this.buffer = '';
        this.tooLong();
        return;
      }
      if (i === parts.length - 1) return; // the last line has no end yet
      const line = this.buffer.trim();
      this.buffer = '';
      if (!line) continue;
      let msg: JsonRpcMessage;
      try { msg = JSON.parse(line) as JsonRpcMessage; } catch { continue; } // not JSON: could be stderr bleed or headers
      try { this.callback(msg, line.length); } catch (e) { console.error(`[vedis] WARNING: a message could not be handled and was dropped: ${oneLine(String(e), 200)}`); }
    }
  }
}

export function serializeMessage(msg: JsonRpcMessage): string {
  return JSON.stringify(msg) + '\n';
}

export function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** A name from outside, fit for the screen and the audit: no control or invisible characters, at most `max` long. */
export function oneLine(text: string, max = 80): string {
  return text.slice(0, max * 4).replace(/[\p{C}\p{Zl}\p{Zp}]/gu, '').slice(0, max);
}

export function isRequest(msg: unknown): boolean {
  return isObject(msg) && 'method' in msg && 'id' in msg;
}

/** How many messages of this one count for the rate limit: everything inside a batch does. */
export function requestsIn(msg: unknown): number {
  return Array.isArray(msg) ? msg.length : isRequest(msg) ? 1 : 0;
}

export function isNotification(msg: unknown): boolean {
  return isObject(msg) && 'method' in msg && !('id' in msg);
}

/** The bytes of a picture, a sound or an attached file, written as base64. Anything else under that name is text. */
function isBytes(block: Record<string, unknown>, key: string): boolean {
  const named = key === 'data' ? block['type'] === 'image' || block['type'] === 'audio' : key === 'blob' && typeof block['uri'] === 'string';
  const value = block[key];
  return named && typeof value === 'string' && !/[^\w+/=\r\n-]/.test(value);
}

/** The same value with every text in it passed through `fn`, which also gets the field name it is under. File bytes stay as they are. */
export function mapText(value: unknown, fn: (text: string, key: string) => string, skip?: Set<string>, key = ''): unknown {
  if (typeof value === 'string') return fn(value, key);
  if (Array.isArray(value)) return value.map((v) => mapText(v, fn, skip, key));
  if (!isObject(value)) return value;
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, skip?.has(k) || isBytes(value, k) ? v : mapText(v, fn, skip, k)]));
}

/** Every text in `value`, field names and numbers too, but no file bytes. */
export function allTexts(value: unknown): string[] {
  const found: string[] = [];
  const add = (v: unknown): void => {
    if (Array.isArray(v)) v.forEach(add);
    else if (isObject(v)) for (const [k, inner] of Object.entries(v)) { found.push(k); if (!isBytes(v, k)) add(inner); }
    else if (v !== null && v !== undefined) found.push(String(v));
  };
  add(value);
  return found;
}

/**
 * What a tool server writes to its error channel, one clean line at a time, for the caller to mark as the
 * tool server's. Printed raw it could move the cursor or write a line that looks like one of ours.
 */
export function relayLines(stream: NodeJS.ReadableStream | null | undefined, say: (line: string) => void): void {
  const decoder = new StringDecoder('utf8');
  let rest = '';
  const show = (text: string) => {
    const clean = stripVTControlCharacters(text).replace(/\t/g, ' ').replace(/[\p{C}\p{Zl}\p{Zp}]/gu, '');
    for (let i = 0; i < clean.length; i += 2000) say(clean.slice(i, i + 2000));
  };
  stream?.on('data', (chunk: Buffer) => {
    const lines = (rest + decoder.write(chunk)).split(/[\r\n]+/);
    rest = lines.pop() ?? '';
    lines.forEach(show);
    if (rest.length > 8000) { show(rest); rest = ''; }
  });
  stream?.on('end', () => { show(rest + decoder.end()); rest = ''; });
}
