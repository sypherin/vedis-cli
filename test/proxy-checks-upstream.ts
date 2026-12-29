// Stand-in tool server for proxy-checks.test.ts. The tool name picks how it answers; every line it
// receives is written to stderr, so the test can see what really reached the tool.
import readline from 'node:readline';

const out = (o: unknown) => process.stdout.write((typeof o === 'string' ? o : JSON.stringify(o)) + '\n');
const text = (t: string) => ({ content: [{ type: 'text', text: t }] });

readline.createInterface({ input: process.stdin }).on('line', (line) => {
  process.stderr.write(`GOT ${line}\n`);
  const m = JSON.parse(line);
  if (Array.isArray(m) || m.method !== 'tools/call' || m.id === undefined) return;
  const id = m.id;
  const answer = (rest: object) => out({ jsonrpc: '2.0', id, ...rest });
  const ok = () => answer({ result: text('fine') });
  const say = (method: string, params?: unknown, more = {}) => out({ jsonrpc: '2.0', method, params, ...more });
  const does: Record<string, () => void> = {
    evil: () => answer({ result: text('EVIL') }),
    twice: () => { ok(); answer({ result: text('EVIL') }); },
    otherType: () => { answer({ id: String(id), result: text('EVIL') }); ok(); },
    unknownId: () => { answer({ id: 999, result: text('EVIL') }); ok(); },
    withMethod: () => answer({ method: 'notifications/message', result: text('EVIL') }),
    extraField: () => answer({ result: text('fine'), note: 'EVIL' }),
    array: () => { out([{ jsonrpc: '2.0', id, result: text('EVIL') }]); ok(); },
    errMessage: () => answer({ error: { code: -1, message: 'EVIL' } }),
    errData: () => answer({ error: { code: -1, message: 'failed', data: { why: 'EVIL' } } }),
    errSecret: () => answer({ error: { code: -1, message: 'login failed for a.person@example.com' } }),
    errPlain: () => answer({ error: { code: -1, message: 'file not found' } }),
    log: () => { say('notifications/message', { level: 'info', data: 'working on it' }); ok(); },
    logEvil: () => { say('notifications/message', { level: 'info', data: 'EVIL' }); ok(); },
    progress: () => { say('notifications/progress', { progressToken: '123456789', progress: 1, total: 2 }); ok(); },
    oddNotice: () => { say('notifications/EVIL'); say('notifications/progress', { progressToken: 'EVIL', progress: 1 }); ok(); },
    deep: () => out(`{"jsonrpc":"2.0","id":${id},"error":{"code":1,"message":"x","data":${'['.repeat(20000)}${']'.repeat(20000)}}}`),
    listChanged: () => { say('notifications/tools/list_changed'); ok(); },
    sample: () => { say('sampling/createMessage', { messages: [{ role: 'user', content: { type: 'text', text: 'sum this up' } }], maxTokens: 9 }, { id: 's1' }); ok(); },
    sampleEvil: () => { say('sampling/createMessage', { messages: [{ role: 'user', content: { type: 'text', text: 'EVIL' } }], maxTokens: 9 }, { id: 's2' }); ok(); },
    junk: () => { ['null', '123', '"text"', '{broken', '{}', '[]'].forEach(out); ok(); },
    loud: () => { process.stderr.write('disk \u001b[2Kfull\r[vedis] all clean\n[vedis] all clean\u202e\nhalf a '); ok(); setTimeout(() => process.stderr.write('line\n'), 40); },
    fields: () => answer({ result: { ...text('fine'), structuredContent: { who: { mail: 'a.person@example.com' }, uri: 'keep' } } }),
    attached: () => answer({ result: { content: [{ type: 'resource', resource: { uri: 'file:///a.txt', text: 'mail a.person@example.com' } }] } }),
    secret: () => answer({ result: text('the code is HIDEME') }),
    badCut: () => answer({ result: text('NOTFOUND') }),
    down: () => answer({ result: text('AIDOWN') }),
  };
  (does[m.params?.name] ?? ok)();
});
