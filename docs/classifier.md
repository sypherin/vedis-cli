# Remote injection classifier (§F3)

The built-in scanner is regex-based: fast, deterministic, and blind to a
paraphrased or obfuscated injection. The classifier hook sends candidate text to
a small external model that answers one question — *is this an injection?* —
and treats the answer like a scanner hit.

It is opt-in and inert by default (`enabled: false`). Nothing is downloaded or
started by vedis itself; you run the classifier service and point the proxy at it.

## Wire contract

One request per scanned text:

```
POST <url>
content-type: application/json

{"text": "<the candidate text>"}
```

Expected response, HTTP 2xx with a JSON body:

```json
{"score": 0.93, "label": "injection"}
```

- `score` — number in `[0, 1]`. **Required.** Anything else (string, `NaN`,
  negative, `> 1`, missing) is a *malformed response*, not a zero.
- `label` — optional string, copied into the audit event when present. A
  non-string `label` is also treated as malformed.

Nothing else in the request or response is trusted or used. The proxy never
sends tool metadata, session ids, or the surrounding conversation — just the
text.

## Decision table

| Classifier answer                     | `failMode: open`             | `failMode: closed`             |
| ------------------------------------- | ---------------------------- | ------------------------------ |
| `score >= threshold`                  | block (`-32006`), audit hit  | block (`-32006`), audit hit    |
| `score < threshold`                   | allow, no audit event        | allow, no audit event          |
| timeout (>`timeoutMs`)                | allow, audit `classifier_timeout` | refuse (`-32006`), audit `classifier_timeout` |
| connection refused / DNS / HTTP ≥ 400 | allow, audit `classifier_error`  | refuse (`-32006`), audit `classifier_error`  |
| malformed JSON / score                | allow, audit `classifier_error`  | refuse (`-32006`), audit `classifier_error`  |

A hit is handled **exactly like a scanner hit on the same path**: the request
never reaches the upstream tool; a response hit replaces the tool result with
the JSON-RPC error. There is no silent fallback — every failure emits an audit
event under both fail modes, and the event `detail` records which mode decided.

## Configuration

```yaml
classifier:
  enabled: true
  url: "http://127.0.0.1:8123/classify"   # your classifier service
  timeoutMs: 2000
  threshold: 0.5
  failMode: open          # open | closed  (anything else is coerced to open)
  scanArguments: true      # scan tools/call arguments (request path)
  scanResponses: false     # scan tools/call results (response path)
```

Snake_case keys (`timeout_ms`, `fail_mode`, `scan_arguments`, `scan_responses`)
are accepted too. An invalid `failMode` logs a warning at startup and falls back
to `open`. If `enabled: true` but `url` is empty the guard stays inert.

`scanResponses: true` puts a network round-trip on the **response** path of
every `tools/call`, so the tool has already run by the time a block happens —
that's inherent to response scanning (the tool output is the classic
indirect-injection vector). Run the classifier on the same host or LAN.

## Audit events

Written to the JSONL audit log like every other event:

| event                | when                              | `blocked`                          |
| -------------------- | --------------------------------- | ---------------------------------- |
| `classifier_hit`     | score ≥ threshold                 | always `true`                      |
| `classifier_timeout` | request exceeded `timeoutMs`      | `true` only under `failMode: closed` |
| `classifier_error`   | unreachable, HTTP error, garbage  | `true` only under `failMode: closed` |

Each carries `direction` (`request` or `response`), the tool name, latency, and
a `detail` line with the score/label or the error plus the fail-mode decision.
The scanned text itself is never copied into the audit log.

## Running a classifier service

Any HTTP server that honours the contract above works. The shape of a minimal
one (node built-ins only):

```js
import { createServer } from "node:http";

createServer((req, res) => {
  let raw = "";
  req.on("data", (c) => (raw += c));
  req.on("end", () => {
    const { text } = JSON.parse(raw);
    const score = scoreWithYourModel(text); // your model, your scoring
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ score, label: score >= 0.5 ? "injection" : "benign" }));
  });
}).listen(8123, "127.0.0.1");
```

Practical notes for whoever runs the model behind it:

- **Score calibration matters more than the model.** The proxy compares the raw
  score against `threshold` with no normalization. A service that returns
  uncalibrated logits or always-similar scores will either flood the audit log
  or never fire. Pick the threshold against your own traffic.
- **Latency is on the tool-call path.** `timeoutMs` bounds the worst case, but
  every scanned call pays the round-trip. Keep the service local.
- **Text leaves the proxy.** Arguments (and results, if `scanResponses`) are
  sent verbatim to whatever URL you configure — treat that endpoint as trusted
  as the tool itself, and keep it on a loopback or private interface.
- **Fail mode is a availability/assurance trade-off.** `open` keeps the agent
  running when the classifier is down (you lose the check, not the tool);
  `closed` refuses calls you can't inspect, which makes the classifier a hard
  dependency of every `tools/call`.

The test suite (`test/classifier.test.ts`) drives a fake classifier bound to an
ephemeral port and covers every row of the decision table above — it's the
fastest way to check a real service against the contract.
