import { StringDecoder } from 'node:string_decoder';
import { stripVTControlCharacters } from 'node:util';
import type { JsonRpcMessage } from '../types.js';

/**
 * MCP stdio transport uses newline-delimited JSON-RPC messages.
 * This handles parsing and serialization.
 */
export class MessageParser {
  private buffer = '';
  private callback: (msg: JsonRpcMessage) => void;

  constructor(callback: (msg: JsonRpcMessage) => void) {
    this.callback = callback;
  }

  feed(chunk: string): void {
    this.buffer += chunk;
    const lines = this.buffer.split('\n');
    // Keep the last (possibly incomplete) line in the buffer
    this.buffer = lines.pop() ?? '';

    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const msg = JSON.parse(trimmed) as JsonRpcMessage;
        this.callback(msg);
      } catch {
        // Skip non-JSON lines (could be stderr bleed or headers)
      }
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

export function isNotification(msg: unknown): boolean {
  return isObject(msg) && 'method' in msg && !('id' in msg);
}

/** The same value with every text in it passed through `fn`. */
export function mapText(value: unknown, fn: (text: string) => string, skip?: Set<string>): unknown {
  if (typeof value === 'string') return fn(value);
  if (Array.isArray(value)) return value.map((v) => mapText(v, fn, skip));
  if (!isObject(value)) return value;
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, skip?.has(k) ? v : mapText(v, fn, skip)]));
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
