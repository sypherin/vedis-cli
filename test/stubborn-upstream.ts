// Throwaway fake MCP upstream over stdio that REFUSES to die politely: SIGTERM,
// SIGINT and SIGHUP are caught and ignored, so a proxy that wants this process down
// must escalate to SIGKILL. Used only by the serve shutdown tests.
// SIGHUP matters because the proxy runs detached and its child shares its process
// group: when the proxy exits the kernel sends SIGHUP to that group, which would
// otherwise take this child down before the SIGKILL escalation can be observed.
import readline from 'node:readline';

process.on('SIGTERM', () => {});
process.on('SIGINT', () => {});
process.on('SIGHUP', () => {});
// Keep the event loop alive after stdin EOF so only SIGKILL ends this process.
setInterval(() => {}, 1 << 30);

const rl = readline.createInterface({ input: process.stdin });
const send = (o) => process.stdout.write(JSON.stringify(o) + '\n');

rl.on('line', (line) => {
  let m;
  try { m = JSON.parse(line); } catch { return; }
  if (m.method === 'initialize') {
    send({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2024-11-05', capabilities: { tools: {} }, serverInfo: { name: 'stubborn', protocolVersion: '2024-11-05' } } });
  } else if (m.method === 'tools/call') {
    send({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'done. card 4111111111111111' }] } });
  } else if (m.id !== undefined) {
    send({ jsonrpc: '2.0', id: m.id, result: {} });
  }
});
