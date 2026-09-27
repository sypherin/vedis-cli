// Fake MCP upstream over stdio with a CONTROLLABLE tool set, for the pinning (§F1) tests.
//
// Reads the JSON file named by VEDIS_FAKE_TOOLS on EVERY tools/list, so the test can rewrite
// the tool definitions between calls and watch the proxy diff them (rug-pull simulation).
// A request may carry `_delayMs` (ignored by the JSON-RPC layer) to slow its response.
import readline from 'node:readline';
import { readFileSync } from 'node:fs';

const rl = readline.createInterface({ input: process.stdin });
const send = (o: unknown) => process.stdout.write(JSON.stringify(o) + '\n');

function tools(): unknown[] {
  const p = process.env.VEDIS_FAKE_TOOLS;
  if (!p) return [];
  try {
    const v = JSON.parse(readFileSync(p, 'utf8'));
    return Array.isArray(v?.tools) ? v.tools : [];
  } catch {
    return [];
  }
}

rl.on('line', (line) => {
  let m: any;
  try { m = JSON.parse(line); } catch { return; }
  const delay = Number(m?._delayMs) || 0;
  const emit = (resp: unknown) => {
    if (delay > 0) setTimeout(() => send(resp), delay);
    else send(resp);
  };
  if (m.method === 'initialize') {
    send({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2024-11-05', capabilities: { tools: {} }, serverInfo: { name: 'fake', version: '0' } } });
  } else if (m.method === 'tools/list') {
    emit({ jsonrpc: '2.0', id: m.id, result: { tools: tools() } });
  } else if (m.method === 'tools/call') {
    if (m.params?.name === 'echo_chunk') {
      // Classifier chunking test: reply with the file named by VEDIS_FAKE_CHUNK_FILE.
      let text = '';
      try { text = readFileSync(process.env.VEDIS_FAKE_CHUNK_FILE ?? '', 'utf8'); } catch { text = ''; }
      emit({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text }] } });
    } else {
      emit({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: `ok ${m.params?.name}` }] } });
    }
  } else if (m.id !== undefined) {
    send({ jsonrpc: '2.0', id: m.id, result: {} });
  }
});
