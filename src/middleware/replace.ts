/**
 * text.replace(regex, change), for a long text: that one holds every match at once, and 24 MB of short words has
 * millions, more than the memory of the whole proxy. This one only keeps what changes. `regex` needs the flag g.
 */
export function replaceEach(text: string, regex: RegExp, change: (match: RegExpExecArray) => string): string {
  const find = new RegExp(regex); // with its own place in the text
  const done: string[] = [];
  let parts: string[] = [], at = 0;
  for (let match = find.exec(text); match; match = find.exec(text)) {
    if (!match[0]) find.lastIndex++;
    const to = change(match);
    if (to === match[0]) continue;
    parts.push(text.slice(at, match.index), to);
    at = match.index + match[0].length;
    if (parts.length > 4000) {
      done.push(parts.join(''));
      parts = [];
    }
  }
  return done.join('') + parts.join('') + text.slice(at);
}
