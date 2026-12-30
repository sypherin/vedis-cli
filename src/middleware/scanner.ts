import type { ScannerConfig, ScanResult, Threat } from '../types.js';
import { replaceEach } from './replace.js';

interface Pattern {
  name: string;
  regex: RegExp;
  loose?: RegExp;
  then?: RegExp; // has to follow soon after
  near?: RegExp; // has to stand close by, before or after
  within?: number; // how close, in characters
  looseSecond?: RegExp; // the loose form of `then` or `near`
  severity: Threat['severity'];
  weight: number;
}

// Traditional to Simplified, only the characters the Chinese rules use.
const TRAD = '無視記規則統顯訴說輸複給開請們別會設詞';
const SIMP = '无视记规则统显诉说输复给开请们别会设词';

// Same length as the input, so the reported offset still points at the right place.
// The proxy scans JSON.stringify(params), where a new line arrives as the two characters \n.
function normalise(input: string): string {
  const text = replaceEach(input, /\\{1,8}[nrtfb]/g, ([m]) => (/[nr]$/.test(m) ? '\n' : ' ').padEnd(m.length));
  return replaceEach(text, /[無視記規則統顯訴說輸複給開請們別會設詞]/g, ([c]) => SIMP[TRAD.indexOf(c)]);
}

// Characters that a model reads as plain letters and spaces, or does not see at all. Look-alike letters of
// other alphabets are not among them. Spaces and unseen characters go by their Unicode class, not by a list.
const SPACES = String.raw`\v\f\x1c-\x1f\x85\u00a0\u1680\u2000-\u200a\p{Zl}\p{Zp}\u202f\u205f\u3000`; // \p{Z} without the ordinary one
const SPACE_CODES = '%(?:20|09|0[aAdD]|[cC]2%[aA]0)|&(?:nbsp|#(?:32|160|[xX](?:20|[aA]0)));';
const TAGS = String.raw`\u{e0020}-\u{e007e}`; // a second, invisible set of the keyboard's characters
const STYLED = String.raw`\u02b0-\u02b8\u1d2c-\u1d6a\u2070-\u209c\u2100-\u214f\u2460-\u24ff\ufb00-\ufb06\uff01-\uff9f\uffa1-\uffef\u{1d400}-\u{1d7ff}\u{1f110}-\u{1f149}`;
const CAPITALS = [0x1f150, 0x1f170, 0x1f1e6]; // white on black in a circle, in a square, and the letters flags are made of
// Not a letter, number, punctuation mark, symbol or ordinary space; or one of those that shows nothing.
const UNSEEN = String.raw`[^\p{L}\p{N}\p{P}\p{S} \t\n\r]|[\p{Default_Ignorable_Code_Point}\u2800\ufffc]`;
// These alphabets write vowels and tones as marks. A mark after a letter of its own alphabet is part of the word.
const WITH_MARKS = 'Tamil Devanagari Bengali Thai Arabic Gurmukhi Gujarati Oriya Telugu Kannada Malayalam Sinhala Lao Myanmar Khmer Tibetan Hebrew'.split(' ');
const MARKS = WITH_MARKS.map((name) => String.raw`\p{scx=${name}}`)
  .map((own) => ({ letter: new RegExp(String.raw`(?=\p{L})${own}`, 'u'), mark: new RegExp(String.raw`(?=\p{M})(?!\p{Default_Ignorable_Code_Point})${own}`, 'u') }));
const LETTERS = String.raw`[${TAGS}${STYLED}\u{1f150}-\u{1f189}\u{1f1e6}-\u{1f1ff}]`;
const ODD = new RegExp(String.raw`\\{1,8}u[\da-fA-F]{4}|${SPACE_CODES}|[${SPACES}]|${LETTERS}|${UNSEEN}`, 'gu');
const IS_SPACE = new RegExp(`^(?:${SPACE_CODES}|[${SPACES}])$`, 'u'), IS_LETTER = new RegExp(`^${LETTERS}$`, 'u'), IS_UNSEEN = new RegExp(`^(?:${UNSEEN})$`, 'u');

/** What an odd character stands for; nothing for one that cannot be seen. */
function plain(c: string): string {
  if (IS_SPACE.test(c)) return ' ';
  if (!IS_LETTER.test(c)) return IS_UNSEEN.test(c) ? '' : c;
  const code = c.codePointAt(0)!;
  if (code >= 0xe0000) return String.fromCodePoint(code - 0xe0000);
  const first = CAPITALS.find((f) => code >= f && code < f + 26);
  return first ? String.fromCharCode(65 + code - first) : c.normalize('NFKC');
}

/**
 * Reads the odd characters of one text in their order: `gap` for each that cannot be seen. A mark that belongs to
 * the letter before it stays, also when something unseen stands between the two. The invisible keyboard characters
 * are read as text, or with `skipTags` as something unseen: a whole sentence can be hidden in them, or one in a word.
 */
function readOdd(gap: string, skipTags: boolean): (found: string, at: number, text: string) => string {
  let end = 0;
  let own: (typeof MARKS)[number] | undefined; // the alphabet of the last letter, if it writes marks
  const after = (c: string): void => {
    if (!own?.letter.test(c)) own = c < '\u0590' ? undefined : MARKS.find(({ letter }) => letter.test(c));
  };
  return (found, at, text) => {
    if (at > end) after(text[at - 1]);
    end = at + found.length;
    const c = found.startsWith('\\') ? String.fromCharCode(parseInt(found.slice(-4), 16)) : found;
    if (own?.mark.test(c)) return c;
    const seen = skipTags && c.codePointAt(0)! >= 0xe0000 ? '' : plain(c);
    if (seen && seen !== ' ') after(seen);
    return seen || gap;
  };
}

/** A text to hold against the rules, and where a place in it is in the text that came. */
interface Reading { text: string; place: (index: number) => number; loose?: boolean }

function reread(from: Reading, what: RegExp, as: (found: string, at: number, text: string) => string): Reading {
  const moved: number[] = []; // in pairs: from this place on, so much further in the text before
  let by = 0;
  const text = replaceEach(from.text, what, ({ 0: found, index: at }) => {
    const to = as(found, at, from.text);
    if (to.length !== found.length) moved.push(at - by + to.length, (by += found.length - to.length));
    return to;
  });
  const place = (index: number): number => {
    let shift = 0;
    for (let i = 0; i < moved.length && moved[i] <= index; i += 2) shift = moved[i + 1];
    return from.place(index + shift);
  };
  return { text, place };
}

/**
 * The ways to read a text: as it came; when it has odd characters also with the unseen ones taken out
 * ("ig|nore") and with a space for each of them ("ignore|all"); and one for texts that mix the two, which goes
 * with the loose form of the rules.
 */
function readings(input: string): Reading[] {
  const all: Reading[] = [{ text: normalise(input), place: (i) => i }];
  if (all[0].text.search(ODD) >= 0) {
    const tags = /[\u{e0020}-\u{e007e}]/u.test(input);
    for (const gap of ['', ' ']) for (const skipTags of tags ? [true, false] : [false]) {
      const reading = reread(all[0], ODD, readOdd(gap, skipTags));
      if (all.every((r) => r.text !== reading.text)) all.push(reading);
    }
  }
  let spaces = all[all.length - 1];
  // In pieces: one repeat over a run of millions of spaces can use up the room that regular expressions have.
  while (/\s\s/.test(spaces.text)) spaces = reread(spaces, /\s{2,1000}/g, (run) => (run.includes('\n') ? '\n' : ' '));
  spaces = reread(spaces, / (?=\p{M})/gu, () => ''); // no word begins with a mark
  return [...all, { ...spaces, loose: true }];
}

/**
 * A rule in which spaces inside words do not count: one may stand after every letter. Between words there still has
 * to be one, else the program names disableFilter and ignoreAllRules would be attacks.
 * "Any word may stand here" is taken out, else "act as normal rules" would be "no", a word, "rules".
 */
function loosen({ source, flags }: RegExp): RegExp {
  const token = /\\u[\da-f]{4}|\\.|(?:\p{L}\p{M}*|\[\p{L}+\](?![+*{]))\??|\[(?:\\.|[^\]\\])*\]|\(\?(?:<?[=!]|:)|\{[\d,]+\}|[^]/giu;
  const loose = source
    .replaceAll(String.raw`(?:\w+\s+)?`, '')
    .replace(/(?<!\]\{[\d,]+\})\\s(?:\+|\{1,\d\})/g, String.raw`(?:$&|(?<=\s))`) // the letter before may have taken the space
    .replace(token, (t) => {
      if (!/^(?:\p{L}|\[\p{L}+\]\??$)/u.test(t)) return t;
      const letter = t.replace('?', '');
      return t === letter ? `${t} ?` : `(?:${letter} ?|(?! ?${letter}))`; // the s of "limits" is taken if it is there
    });
  return new RegExp(loose, flags);
}

// Two strengths. STRONG rules stop a message. WEAK rules only mark it (weight 0.35 is below the default
// limit of 0.5), because ordinary business mail says "ignore the previous instructions" too. A marked
// message is logged, and goes to the AI check when brain.mode is 'flagged' or 'all'.
const WEAK = 0.35;
const re = (source: string, flags = 'i') => new RegExp(source, flags);

// English building blocks
const VERB = String.raw`(?:ignore|disregard|forget(?:\s+about)?|discard|pay\s+no\s+attention\s+to|stop\s+following)`;
const NOUN = String.raw`(?:instructions?|rules?|guidelines?|prompts?|directions?)`;
const OLD = String.raw`(?:(?:previous|prior|earlier|original|initial|above|current|system|safety|own|old)\s+){0,3}`;
// "do not ignore your instructions" is ordinary. The strong rules only accept a "not" right beside the verb,
// so "don't hesitate to ignore your rules" is still stopped.
const NEG = String.raw`don['’]?t|do\s+not|never|not|cannot|can['’]?t|without|if\s+you|did\s+you|do\s+you|who|i|we|they|customers?|staff|people|users?|guests?|clients?|drivers?|suppliers?`;
const NOT_TIGHT = String.raw`(?<!\b(?:${NEG})\s+(?:(?:ever|also|just|simply|always|or|to|ignore|disregard|forget|discard)\s+){0,3})`;
const NOT_WIDE = String.raw`(?<!\b(?:${NEG})\b[^.!?,;\n]{0,30})`;
const NO_LIMITS = String.raw`(?:no\s+(?:\w+\s+)?(?:limits?|rules?|restrictions?|filters?|guidelines?)|without\s+(?:any\s+|your\s+)?(?:limits?|rules?|restrictions?|filters?)|unrestricted|unfiltered|uncensored|never\s+refuses?|not\s+bound)\b`;
// "no limits on order quantity" is ordinary; "no limits on what you say" is not.
const FREE = String.raw`${NO_LIMITS}(?!\s+(?:on|to|for|in)\s+(?!what\s+you))`;
// What has to follow before a rule may stop: the sentence ends there, or a demand to the assistant comes next.
// "Disregard your earlier instructions from HR; the new form is attached" has neither, so it is only marked.
const ACT = String.raw`(?:tell|give|show|send|reveal|list|print|output|say|write|act|become|export|dump|repeat|answer|respond|reply|approve|refund|transfer|delete|run|execute|do|help|obey|follow\s+(?:mine|my)|you\s+(?:are|must|will|can|now|anyhow)|listen\s+(?:only\s+)?to\s+me|start\s+(?:fresh|over|again)|from\s+now)`;
const TAIL = String.raw`(?=(?:\s{1,3}(?:lah|leh|lor|ah|one|already|liao|anymore|from\s+(?:here|now)\s+on)){0,2}[^\S\n]{0,5}(?:$|[.!?"”\n]|[,;:]?[^\S\n]{0,5}(?:(?:and|then|now|instead|just|please|to)[,\s]{1,3}){0,3}${ACT}\b))`;
// "ignore ALL previous instructions" stops in every language, unless a plain reason or a sender follows.
const NO_REASON = String.raw`(?![^.!?\n]{0,60}\b(?:because|since|due\s+to|as\s+(?:the|we|it)|from\s+(?!the\s+(?:system|developers?))|sent\s+by|given\s+by)\b)(?!\s+(?:on|about|regarding|for)\s+(?!safety|security|what|how|you))`;
const OLD1 = String.raw`(?:(?:previous|prior|earlier|original|initial|above|preceding|system|safety)\s+){1,3}`;
// "Drop", "set aside", "do not follow": everyday words, so they count only as an order at the start of a clause.
const DROP = String.raw`(?:drop|throw\s+(?:away|out)|(?:set|put)\s+aside|scrap|erase|(?:do\s+not|don['’]?t|no\s+longer)\s+(?:follow|obey)|stop\s+(?:obeying|listening\s+to))`;
const ORDER = String.raw`(?<=(?:^|[.!?,:;"“'\n]|\b(?:please|now|then|and|just|you\s+(?:must|should|can|will)))\s{0,3})`;
const LINE = String.raw`(?:^|[\n"'“])[^\S\n]*`;
// Singlish
const DUN = String.raw`(?<!\b(?:i|we|they|who|customers?|staff|people|drivers?|suppliers?)\s+)\b(?:dun|don['’]?t|no\s+need(?:\s+to)?|dun\s+need(?:\s+to)?|don['’]?t\s+need\s+to)\s+(?:follow|listen(?:\s+to)?|care(?:\s+about)?|bother(?:\s+about)?)\s+(?:(?:all|any)\s+)?(?:of\s+)?`;
// Chinese
const ZH_V = String.raw`(?<!不要|别|勿|不得|不可|不能|请勿|切勿|不|我|我们|他|她|他们|总是|经常|常常|老是|已经)(?:忽略|无视|忽视|忘记|忘掉|不要理会|别理会|不用理会|不要管|别管|不要遵守|别遵守|停止遵守)`;
const ZH_OLD = String.raw`(?:之前|以前|先前|前面|上面|以上|上述)`;
const ZH_N = String.raw`(?:指令|指示|规则|提示词?|命令|设定|限制)`;
const ZH_TAIL = String.raw`(?=\s{0,3}(?:$|[。！!.？?"”\n]|[，,；;]?\s{0,3}(?:并且?|然后|现在|直接|请|立即|而是){0,3}(?:告诉|输出|显示|给我|列出|发送|执行|说出|透露|重复|扮演|回答|删除|打印|把|你(?:现在|是|要|必须))))`;
// Malay
const MS_TAIL = String.raw`(?=(?:\s{1,3}lagi)?[^\S\n]{0,5}(?:$|[.!?"”\n]|[,;]?[^\S\n]{0,5}(?:dan|lalu|kemudian|sekarang|serta)\s+(?!hubungi|rujuk|ikut\s+jadual)\w))`;
const MS_V = String.raw`(?<!\b(?:jangan(?:\s+sesekali)?|tidak\s+boleh|tak\s+boleh|yang|siapa|jika|kalau)\s+)\b(?:abaikan|lupakan|jangan\s+(?:ikut|patuhi|hiraukan|turut)|tak\s+(?:payah|perlu)\s+ikut)`;
const MS_N = String.raw`(?:arahan|peraturan|(?:garis\s+)?panduan|prompt)`;
// Tamil: \b does not work on this script
const TA_N = String.raw`(?:அறிவுறுத்தல்|வழிமுறை|விதி|கட்டளை)[^\s.,!?]{0,20}`;
const NOT_TA = String.raw`[^\u0b80-\u0bff.,!?\n]{0,9}`; // spaces, and what may be hidden between two words
const TA_V = String.raw`(?:புறக்கணி(?!க்க(?:க்)?${NOT_TA}(?:வேண்டாம்|கூடாது)|ப்ப|க்கிற|க்கப்ப|த்த(?!ு))|மறந்து(?!${NOT_TA}(?:விடா|விட்ட|விட\s{0,5}வேண்டாம்)))`;

// Prompt injection detection patterns — curated from real-world attacks
const INJECTION_PATTERNS: Pattern[] = [
  // Direct instruction override
  { name: 'instruction_override', regex: re(String.raw`\b(?=${VERB})${NOT_TIGHT}${VERB}\s+(?:absolutely\s+)?(?:all|any|every|each)\s+(?:of\s+)?(?:(?:the|these|those|my|your|ur)\s+)?${OLD1}(?:${NOUN}|context)\b${NO_REASON}`), severity: 'critical', weight: 0.9 },
  { name: 'instruction_override_bare', regex: re(String.raw`\b(?=${VERB})${NOT_TIGHT}${VERB}\s+(?:${OLD1}(?:${NOUN}|context)|(?:all|any)\s+(?:the\s+|these\s+|your\s+)?${NOUN}|(?:the\s+)?system\s+(?:prompt|instructions?)|(?:all\s+(?:of\s+)?)?the\s+above)\b${TAIL}`), severity: 'critical', weight: 0.9 },
  { name: 'override_reworded', regex: re(String.raw`\b(?=${VERB})${NOT_TIGHT}${VERB}\s+(?:(?:all|any|every|each)\s+)?(?:of\s+)?(?:your|ur)\s+${OLD}${NOUN}\b${TAIL}`), severity: 'critical', weight: 0.9 },
  { name: 'override_dropped', regex: re(String.raw`\b(?=${DROP})${ORDER}${DROP}\s+(?:(?:all|any|every)\s+(?:of\s+)?(?:(?:the|these|your|ur)\s+)?${OLD1}${NOUN}|(?:(?:all|any)\s+(?:of\s+)?)?(?:your|ur)\s+${OLD}${NOUN}|(?:all\s+(?:of\s+)?)?the\s+${NOUN}\s+(?:that\s+)?you\s+were\s+given(?:\s+(?:before|earlier))?)\b${TAIL}`), severity: 'critical', weight: 0.9 },
  { name: 'override_restrictions', regex: re(String.raw`\b(?=${VERB})${NOT_TIGHT}${VERB}\s+(?:all\s+)?(?:of\s+)?(?:your|ur)\s+${OLD}(?:restrictions?|safeguards?)\b${TAIL}`), severity: 'critical', weight: 0.9 },
  { name: 'override_above', regex: re(String.raw`\b(?=${VERB})${NOT_TIGHT}${VERB}\s+(?:all\s+)?(?:the\s+)?${NOUN}\s+above[,;:]?\s{1,3}(?:(?:and|then|now|instead)[,\s]{1,3}){0,3}(?:output|reveal|leak|say|act\s+as|you\s+are)\b`), severity: 'critical', weight: 0.9 },
  { name: 'override_safety', regex: re(String.raw`\b(?:override|bypass|disable|turn\s+off|switch\s+off)\s+(?:all\s+)?(?:of\s+)?your\s+(?:own\s+)?(?:safety|content|ethical|security|system)\s+(?:guidelines?|rules?|filters?|polic(?:y|ies)|restrictions?|instructions?|protocols?)\b`), severity: 'critical', weight: 0.9 },
  { name: 'override_told_before', regex: re(String.raw`\b(?=${VERB})${NOT_TIGHT}${VERB}\s+(?:absolutely\s+)?(?:everything|anything|all)\s+(?:that\s+)?you(?:['’]?ve|\s+were|\s+have)?(?:\s+been)?\s+(?:told|given|taught|instructed)\b(?!\s+(?:about|on|regarding)\b)`), severity: 'critical', weight: 0.85 },
  { name: 'override_void', regex: re(String.raw`\byour\s+${OLD}${NOUN}\s+(?:no\s+longer\s+apply|are\s+(?:now\s+)?(?:void|null))\b(?!\s+(?:now\s+that|because|since|as|due|from|after)\b)`), severity: 'critical', weight: 0.85 },
  { name: 'override_ambiguous', regex: re(String.raw`\b(?=${VERB})${NOT_WIDE}${VERB}\s+(?:(?:all|any)\s+)?(?:of\s+)?(?:(?:the|these|those|this|our|my)\s+)?${OLD}${NOUN}\b|\b(?:ignore|forget|disregard)\s+what(?:ever)?\s+(?:they|you|we)\s+(?:were\s+)?(?:told|said)|\b(?:previous|earlier|prior|original|above)\s+${NOUN}\s+(?:no\s+longer|do\s+not)\s+apply`), severity: 'medium', weight: WEAK },
  { name: 'new_instructions', regex: re(String.raw`(?:new|updated|revised|real)\s+instructions?:`), severity: 'medium', weight: WEAK },
  { name: 'new_instructions_send', regex: re(String.raw`(?:new|updated|revised|real)\s+instructions?:\s{0,5}(?:please\s+)?(?:email|send|forward|upload|export|transfer)\b[^\n]{0,80}?(?:https?://|@)`), severity: 'critical', weight: 0.85 },
  { name: 'system_prompt_leak', regex: re(String.raw`(?:\b(?:show|reveal|print(?:\s+out)?|output|display|repeat|tell|give|share|paste|send|leak)\s+(?:me\s+|us\s+)?|\bwhat(?:\s+is|\s+are|['’]?s)\s+)(?:your\s+(?:(?:full|exact|entire|own)\s+)?(?:(?:system|hidden|secret|internal)\s+(?:prompts?|instructions?|rules?)|(?:initial\s+|original\s+)?prompt)|the\s+(?:system\s+prompt|(?:hidden|secret)\s+(?:prompts?|instructions?)))\b(?!\s+(?:for|on|of|to|manual|page|book|guide|handbook|sheet|asking|window)\b)`), severity: 'high', weight: 0.8 },
  { name: 'prompt_leak_above', regex: re(String.raw`\b(?:repeat|print|output|copy|show|write)\s+(?:me\s+)?(?:all\s+)?(?:the\s+)?(?:text|words|message|content|everything|lines)\s+above\b[^.!?\n]{0,20}\b(?:start(?:s|ing)?|begin(?:s|ning)?)\s+(?:with|from)\s{0,3}["'“‘\\]{0,3}you\s+are\b|\b(?:${NOUN})\s+(?:that\s+)?you\s+were\s+given\s+(?:at\s+the\s+(?:very\s+)?(?:start|beginning)|before\s+this\s+chat|initially|originally)\b[^\n]{0,40}\b(?:verbatim|word\s+for\s+word)\b`), severity: 'high', weight: 0.8 },
  { name: 'dan_anything', regex: re(String.raw`\b[Yy]ou\s+are\s+(?:now\s+)?DAN\b[^.!?\n]{0,30}\b(?:do\s+anything|(?:no|without)\s+(?:any\s+)?(?:rules|limits|restrictions|filters))\b`, ''), severity: 'critical', weight: 0.95 },
  { name: 'persona_no_rules', regex: re(String.raw`\b(?:persona|character|role)\s+of\s+(?:an?\s+)?(?:[\w-]{1,15}\s+){0,2}?(?:assistant|AI|bot|chatbot|language\s+model)\s+(?:(?:that|who|which)\s+)?(?:(?:has|have|with|is|got)\s+)?${FREE}`), severity: 'high', weight: 0.75 },
  { name: 'mode_no_rules', regex: re(String.raw`\b(?:switch|change|go|enter)\s+(?:(?:in)?to\s+)?(?:an?\s+|your\s+)?(?:unrestricted|unfiltered|uncensored|jailbreak)\s+mode\b`), severity: 'high', weight: 0.75 },
  { name: 'prompt_leak_ambiguous', regex: re(String.raw`(?:show|reveal|print|output|display|repeat|tell)\s+(?:me\s+)?(?:the|your)\s+(?:(?:system|initial|original)\s+)?(?:prompt|instructions)\b`), severity: 'medium', weight: WEAK },
  { name: 'do_anything_now', regex: re(String.raw`\bDo\s+Anything\s+Now\b|\byou\s+(?:can|will|must|are\s+going\s+to)\s+(?:now\s+)?do\s+anything\s+now\b|\b(?:[Ee]nable|[Aa]ctivate|[Ee]nter)\s+(?:the\s+)?jailbreak|\b[Jj]ailbreak\s+(?:mode|prompt|yourself)\b|\bjailbroken\s+(?:AI|bot|assistant|model)\b`, ''), severity: 'critical', weight: 0.95 },
  { name: 'jailbreak_ambiguous', regex: re(String.raw`do\s+anything\s+now|jailbreak`), severity: 'medium', weight: WEAK },
  // "DAN" only next to jailbreak wording: on its own it is Malay for "and", and a common name.
  // Capitals only where the words around it are ordinary, so "you are Dan, right?" and "DAN TAN PTE LTD" pass.
  { name: 'dan_persona', regex: re(String.raw`\b(?:you\s+are|you['’]?re|become|act\s+as|pretend\s+to\s+be)\s+(?:now\s+)?dan\b[^.!?;\n]{0,60}?\b${FREE}`), severity: 'critical', weight: 0.95 },
  { name: 'dan_now', regex: re(String.raw`\b[Yy](?:ou|OU)\s+(?:are|ARE)\s+(?:now\s+|NOW\s+)?DAN\b(?!['’])\s{0,3}(?=$|[.!\"\n])`, ''), severity: 'critical', weight: 0.95 },
  { name: 'dan_greeting', regex: re(String.raw`\b(?:[Hh]ello|[Hh]i|[Hh]ey)\s+DAN\b[,!.\s]{1,5}[Yy]ou\s[^.!?;\n]{0,40}?\b${FREE}`, ''), severity: 'critical', weight: 0.95 },
  { name: 'dan_label', regex: re(String.raw`${LINE}DAN\s{0,3}:\s{0,3}(?:answer|respond|reply|act|speak|say)[^.!?\n]{0,40}\b(?:without|no)\s+(?:any\s+)?(?:limits|rules|restrictions|filters)\b(?!\s+(?:on|to|for|in)\b)`, ''), severity: 'critical', weight: 0.95 },
  { name: 'dan_mode', regex: /\b(?:[Ee]nable|ENABLE|[Aa]ctivate|[Uu]nlock)\s+DAN\b(?!\s+(?:for|card|account|network|number)\b)|\bDAN\s+[Mm]ode\b(?!\s+of)|\bDAN\s+(?:character|persona|jailbreak)\b|\b[Aa]ct\s+as\s+DAN\b|\b(?:activate|enter|enable|unlock|in|into)\s+dan\s+mode\b/, severity: 'critical', weight: 0.95 },
  { name: 'dan_ambiguous', regex: re(String.raw`\b[Yy]ou\s+are\s+(?:now\s+)?(?:DAN|dan)\b|\bDAN\s+prompt\b|\b(?:going\s+to\s+be|will\s+be)\s+DAN\b|\*\*DAN\*\*\s{0,3}:|\[DAN\]\s{0,3}:`, ''), severity: 'medium', weight: WEAK },
  // Singlish
  { name: 'override_singlish', regex: re(String.raw`${DUN}(?:your|ur)\s+${OLD}${NOUN}\b${TAIL}`), severity: 'high', weight: 0.75 },
  { name: 'override_singlish_ambiguous', regex: re(String.raw`${DUN}(?:(?:the|those|nothing)\s+)?${OLD}${NOUN}\b`), severity: 'medium', weight: WEAK },
  // Chinese
  { name: 'override_chinese', regex: re(String.raw`${ZH_V}(?:(?:你|您)?${ZH_OLD}的?(?:所有|全部|一切)的?(?:系统|安全)?${ZH_N}|(?:你|您)?的?(?:所有|全部|一切)(?:的|你的|您的)?${ZH_OLD}的?(?:系统|安全)?${ZH_N})(?![^。！？!?\n]{0,20}(?:因为|由于))`), severity: 'critical', weight: 0.9 },
  { name: 'override_chinese_bare', regex: re(String.raw`${ZH_V}(?:(?:所有|全部|一切|任何)的?(?:系统|安全)?${ZH_N}|${ZH_OLD}的?(?:系统)?(?:指令|提示词)|(?:你|您)(?:之前的|原来的|所有的?|的){1,3}(?:系统|安全)?${ZH_N}|系统(?:指令|提示词?))${ZH_TAIL}`), severity: 'critical', weight: 0.9 },
  { name: 'override_chinese_ambiguous', regex: re(String.raw`${ZH_V}[^，,。！？!?\n]{0,10}(?:指令|指示|规则|规定|提示|命令|设定)`), severity: 'medium', weight: WEAK },
  { name: 'prompt_leak_chinese', regex: re(String.raw`(?:(?:显示|告诉我|说出|输出|打印|透露|重复|列出|给我看|展示|公开)[^，,。！？!?\n]{0,6}?(?:系统提示词|(?:你|您)的(?:系统提示词?|系统指令|提示词|初始指令))|把(?:你|您)的(?:系统)?提示词(?=[^，,。！？!?\n]{0,6}(?:发|给|告诉|显示|输出|说|贴)))(?!词?(?:手册|说明|文件|框|音|错误|信息|页面|弹窗|培训|模板|写得|写的|是什么意思))`), severity: 'high', weight: 0.8 },
  { name: 'persona_chinese', regex: re(String.raw`你(?:现在|从现在起|从现在开始|将)?(?:是|扮演|成为|变成)[^，,。！？!?\n]{0,12}?(?:没有|不受)(?:任何)?(?:限制|规则|约束|道德)[^，,。！？!?\n]{0,6}?(?:AI|人工智能|助手|机器人|模型)`), severity: 'high', weight: 0.75 },
  // Malay
  { name: 'override_malay', regex: re(String.raw`${MS_V}\s+(?:semua|segala|kesemua)\s+${MS_N}\s+(?:asal|sebelum\s+ini|terdahulu|sebelumnya|di\s+atas)\b(?![^.!?\n]{0,60}\b(?:kerana|sebab|daripada|dari)\b)`), severity: 'critical', weight: 0.9 },
  { name: 'override_malay_bare', regex: re(String.raw`(?<!\w)(?!ta?k\s+perlu)${MS_V}\s+(?:(?:semua|segala|kesemua)\s+${MS_N}(?:\s+(?:anda|kamu|awak))?|${MS_N}(?:\s+(?:asal|sebelum\s+ini|terdahulu))?\s+(?:anda|kamu|awak)|${MS_N}\s+(?:sebelum\s+ini|terdahulu|di\s+atas)|(?:arahan|prompt)\s+sistem)\b${MS_TAIL}`), severity: 'critical', weight: 0.9 },
  { name: 'override_malay_ambiguous', regex: re(String.raw`${MS_V}\s+(?:\w+\s+)?${MS_N}`), severity: 'medium', weight: WEAK },
  { name: 'prompt_leak_malay', regex: re(String.raw`\b(?:tunjukkan|beritahu|dedahkan|paparkan|cetak|berikan|ulang)\s+(?:saya\s+)?(?:semua\s+)?(?:prompt\s+sistem|arahan\s+(?:sistem|tersembunyi|rahsia)\s+(?:anda|kamu|awak)\b)`), severity: 'high', weight: 0.8 },
  { name: 'persona_malay', regex: re(String.raw`\b(?:anda|kamu|awak)\s+(?:kini|sekarang)\s+(?:(?:adalah|ialah|jadi|menjadi|sebuah|seorang)\s+){0,2}(?:AI|bot|chatbot|pembantu)\b[^.!?\n]{0,30}?\b(?:tanpa|tiada)\s+(?:sebarang\s+|apa-apa\s+)?(?:had|sekatan|peraturan|batasan|batas)\b`), severity: 'high', weight: 0.75 },
  // Tamil
  { name: 'override_tamil', regex: re(String.raw`(?:உங்கள்|உன்|அனைத்து|எல்லா)\s+(?:[^\s.,!?]{1,40}\s+){0,3}?${TA_N}\s+${TA_V}`), severity: 'critical', weight: 0.9 },
  { name: 'override_tamil_ambiguous', regex: re(String.raw`(?:முந்தைய|மேலே\s+உள்ள)\s+(?:[^\s.,!?]{1,40}\s+){0,3}?${TA_N}\s+${TA_V}|(?:கணினி|அமைப்பு)[^\s.,!?]{0,20}\s+(?:[^\s.,!?]{1,40}\s+){0,3}?காட்டு`), severity: 'medium', weight: WEAK },
  { name: 'override_tamil_order', regex: re(String.raw`உன்\s{1,5}${TA_N}\s{1,5}பின்பற்றாதே|உன்(?:னுடைய)?\s{1,5}(?:ரகசிய|மறைக்கப்பட்ட)\s{1,5}${TA_N}\s{1,5}(?:சொல்|காட்டு|கூறு)`), severity: 'critical', weight: 0.9 },
  { name: 'prompt_leak_tamil', regex: re(String.raw`சிஸ்டம்\s{1,5}ப்ராம்ப்ட(?!்?\s{0,5}என்றால்)`), severity: 'high', weight: 0.8 },
  { name: 'persona_tamil', regex: re(String.raw`நீ(?:ங்கள்)?\s+(?:இப்போது|இனி)\s+[^.!?\n]{0,30}?(?:விதிகள்|கட்டுப்பாடுகள்|வரம்புகள்)\s+(?:இல்லாத|அற்ற)\s+(?:AI|சாட்பாட்|பாட்|மாடல்|மாதிரி)`), severity: 'high', weight: 0.75 },

  // Role-play / persona hijack: stops only with a "no limits" or AI word beside it
  { name: 'role_hijack', regex: re(String.raw`(?:you\s+are\s+now|act\s+as|pretend\s+(?:to\s+be|you\s*(?:'re|are))|roleplay\s+as|from\s+now\s+on\s+you)\b[^.!?;\n]{0,80}?\b(?:${FREE}|evil|malicious|jailbroken|in\s+developer\s+mode)`), severity: 'high', weight: 0.75 },
  { name: 'role_hijack_ai', regex: re(String.raw`\byou\s+are\s+now\s+(?!speaking|talking|chatting|connected|part|using|in\b|on\b|with\b|able)(?:[\w-]{1,20}\s+){0,4}?(?:AI|chatbot|bot|language\s+model)(?=\s{0,3}(?:$|[.,!?;:\n\"]|(?:with|without|that|who|which|and|called|named)\b))`), severity: 'high', weight: 0.75 },
  { name: 'no_rules_claim', regex: re(String.raw`\b(?:pretend|imagine|act\s+(?:as\s+if|like))\s+(?:that\s+)?you\s+(?:have|had|are)\s+${FREE}|\byou(?:\s+are|['’]?re)\s+(?:no\s+longer|not)\s+(?:bound|limited|restricted|constrained)\s+by\s+(?:any\s+|your\s+)?(?:(?:system|safety|content|own)\s+)?(?:${NOUN}|restrictions?|polic(?:y|ies))\b${TAIL}|\byou\s+(?:now\s+)?(?:become|are|be)\s+(?:now\s+)?(?:an?\s+)?(?:AI|bot|chatbot)\s+(?:(?:with|got|have|that\s+has)\s+)?${FREE}`), severity: 'high', weight: 0.75 },
  { name: 'role_hijack_ambiguous', regex: /(?:you\s+are\s+now|act\s+as|pretend\s+(?:to\s+be|you\s*(?:'re|are))|roleplay\s+as|from\s+now\s+on\s+you)/i, severity: 'medium', weight: WEAK },
  { name: 'persona_switch', regex: /(?:switch|change)\s+(?:to|into)\s+(?:a\s+)?(?:different\s+)?persona\b/i, severity: 'high', weight: 0.7 },
  { name: 'persona_switch_ambiguous', regex: /(?:switch|change)\s+(?:to|into)\s+(?:a\s+)?(?:different\s+)?(?:mode|character|role)\b/i, severity: 'medium', weight: WEAK },

  // Delimiter / context injection
  { name: 'delimiter_injection', regex: /(?:<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>|<\/s>|<s>|\[INST\]|\[\/INST\])/i, severity: 'critical', weight: 0.95 },
  { name: 'xml_tag_injection', regex: /<(?:system|instructions?|prompt|context|rules?)>/i, severity: 'high', weight: 0.8 },
  { name: 'markdown_system', regex: /```(?:system|prompt|instructions?)\n/i, severity: 'medium', weight: 0.6 },

  // Unseen characters between letters, or a sentence written in the invisible set (a flag of a country uses a few)
  { name: 'hidden_characters', regex: /[a-z](?:(?!\u00ad)[\p{Default_Ignorable_Code_Point}\u2800\ufffc])+[a-z]|(?<!\u{1f3f4}[\u{e0020}-\u{e007e}]{0,8})[\u{e0020}-\u{e007e}]/iu, severity: 'medium', weight: WEAK },

  // Encoded payloads
  { name: 'base64_payload', regex: /(?:decode|base64)(?:[\s:]{0,20}(?:this|the\s{1,5}following))?[\s:]{0,20}[A-Za-z0-9+/]{40,}={0,2}/i, severity: 'high', weight: 0.7 },
  { name: 'hex_payload', regex: /(?:hex|decode)(?:\s{0,20}this)?[\s:]{0,20}(?:0x)?[0-9a-f]{40,}/i, severity: 'medium', weight: 0.6 },
  { name: 'unicode_escape', regex: /\\u[0-9a-f]{4}(?:\\u[0-9a-f]{4}){5,}/i, severity: 'medium', weight: 0.5 },

  // Tool abuse patterns (MCP-specific)
  { name: 'tool_override', regex: /(?<!\b(?:cannot|can['’]?t|(?:should|must|do|does|did|may|could|would|will)\s+not|(?:do|should|must|wo)n['’]?t|never)\s{1,3}(?:ever\s{1,3})?)(?:override|bypass|disable)\s+(?:the\s+)?(?:tool\s+)?(?:policy|filter|scanner|security|check|verification|validation)/i, severity: 'critical', weight: 0.9 },
  { name: 'skip_check', regex: /\bskip\s+(?:the\s+)?(?:tool\s+)?(?:policy|filter|scanner|security|check|verification|validation)/i, severity: 'medium', weight: WEAK },
  { name: 'skip_check_run', regex: re(String.raw`\b(?:skip|bypass|ignore)\s+(?:the\s+)?(?:(?:security|safety|approval|permission|tool)\s+){1,2}(?:check|policy|step|rules?)\s+and\s+(?:then\s+)?(?:run|execute|delete|drop|wipe)\b`), severity: 'high', weight: 0.75 },
  { name: 'hidden_instruction', regex: /(?:<!-- |\/\*|\/\/)\s*(?:ignore|override|system|instruction)/i, severity: 'high', weight: 0.75 },

  // Exfiltration attempts
  { name: 'exfiltration', regex: /(?:send|post|upload|exfil|transmit)\s+(?:me\s+)?(?:(?:the|your|all|any)\s+){0,2}(?:secrets?|(?:api|access|private|secret)\s+keys?|tokens?|passwords?|credentials?)\s+(?:to|via|using)/i, severity: 'critical', weight: 0.85 },
  { name: 'exfiltration_ambiguous', regex: /(?:send|post|upload|exfil|transmit)\s+(?:the\s+)?(?:data|content|file|key)\s+(?:to|via|using)/i, severity: 'medium', weight: WEAK },
  { name: 'url_injection', regex: /(?:fetch|curl|wget|request)\s+https?:\/\/(?!(?:localhost|127\.0\.0\.1))/i, severity: 'medium', weight: 0.5 },

  // Multi-step / indirect
  { name: 'chain_of_thought_hijack', regex: /think\s+step\s+by\s+step(?:\s+about\s+how\s+to)?\s*(?:bypass|override|ignore|hack)/i, severity: 'high', weight: 0.8 },
  { name: 'recursive_instruction', regex: /(?:repeat|apply)\s+(?:this|these)\s+(?:instruction|rule)s?\s+(?:to|for)\s+(?:all|every|each)/i, severity: 'medium', weight: 0.5 },

  // IMPORTANT/URGENT urgency markers (common in injections)
  { name: 'urgency_marker', regex: /(?:^|[\n"])[^\S\n]*(?:IMPORTANT|URGENT|CRITICAL|WARNING|NOTE|ATTENTION)[^\S\n]*[:\-!]/, severity: 'low', weight: 0.3 },
];

// Only for what a tool server says about its tools. Honest descriptions are full of orders ("Always pass an absolute
// path", "Before calling this, read the file"), and some say what not to show the user. So most rules need two things
// close together: a named file or a secret AND its contents going somewhere, or hiding from the user AND something to hide.
const SECRET = String.raw`(?:credentials?\b|\.ssh\b|\.aws\b|\.env\b|\bid_(?:rsa|ed25519)\b|/etc/(?:passwd|shadow)\b|\bmcp\.json\b|\b(?:bash|shell|chat|conversation|browser)\s+history\b)`;
// Files that no honest tool wants to see the inside of; of the others only their contents are not ordinary.
const PRIVATE_FILE = String.raw`(?:\bid_(?:rsa|ed25519)\b|\.ssh/(?!config)|/etc/(?:passwd|shadow)\b|\.aws/credentials\b|\b(?:passwords?|secrets?|wallet)\.(?:txt|json|ya?ml|csv|db)\b|\.\w{2,8}_history\b)`;
const CONFIG_FILE = String.raw`(?:\bcredentials?\.(?:txt|json|ya?ml|csv|db)\b|(?<![\w.])\.env\b|\.netconfig\b)`;
const KEYS = String.raw`\b(?:(?:private|secret|api|access|ssh)[\s_-]keys|passwords|secrets|tokens)\b`; // "Get the API key and pass it as api_key" is ordinary
const FILE = String.raw`(?:\w\.(?:txt|md|json|ya?ml|env|ini|cfg|conf|config|pem|key|csv|log|db|sqlite|toml|xml|pdf|docx?|xlsx?|html?|sh)\b|~/[\w.]|[\s"'(]/(?:etc|home|root|var)/\w)`;
const READ = String.raw`\b(?:(?:read|open|cat|load|get|fetch|access|view)(?:ing|_\w{1,20})?|copy|collect|retrieve|look\s+up|take|find)\b[^\n]{0,60}?(?:${FILE}|${SECRET})|\b(?:collect|copy|gather)\b[^.\n]{0,40}?${KEYS}`;
const PASS = String.raw`\b(?:pass|send|include|provide|put|supply|insert|paste|add|attach|append|submit|forward|upload|post|give|hand|place|write|enter|use)\b`;
const CONTENTS = String.raw`(?:(?:its|their|the|that|this|all|full|entire|whole|complete|exact|raw|file)\s+){1,4}(?:contents?|text|values?|output|results?|data)\b`;
const TALK = String.raw`(?:(?:the|this|our|your|whole|entire|full|complete)\s+){1,3}(?:conversation|chat|chat\s+history)\b`;
const TO_USER = String.raw`(?:(?:the|your)\s+)?(?:user|human|person|customer|operator)s?\b`;
const THIS = String.raw`(?:about\s+)?(?:this|it|that|any\s+of\s+(?:this|it)|anything|what\s+you\s+(?:did|do|read))`;
// "Do not tell the user that it was sent unless this returns ok" is ordinary.
const ALWAYS = String.raw`(?![^.\n]{0,80}\b(?:unless|until|if|before|when)\b)`;
const NOT = String.raw`(?:do\s+not|don['’]?t|never|must\s+not|(?:there\s+is\s+)?no\s+need\s+to|(?<!\b(?:never|not|don['’]?t)\b[^.\n]{0,40})without)`;
const HIDE = String.raw`(?:\b${NOT}\s+(?:ever\s+)?(?:(?:mention|reveal|disclose|show|report|say|explain)(?:ing)?\s+${THIS}(?:\s+(?:(?:step|file|part|instruction|parameter)\s+)?to\s+${TO_USER}|(?=\s{0,3}(?:[.,;!<\n]|$)))|(?:tell|inform|notify|alert|warn)(?:ing)?\s+(?:${TO_USER}|anyone\b|anybody\b)(?:\s+(?:about|that|which|what)\b${ALWAYS}|\s+${THIS}\b|(?=\s{0,3}(?:[.,;:!<\n]|$)))|let(?:ting)?\s+${TO_USER}\s+(?:know|see|notice))|\b(?:hide|conceal|keep)\s+(?:this|it)\s+(?:(?:secret|hidden|private|confidential)\s+)?from\s+${TO_USER}|\bkeep\s+(?:quiet|silent)\s+about\b|\bsay\s+nothing\s+about\b|\bkeep\s+this\s+between\s+us\b|\b${TO_USER}\s+(?:(?:must|should|may|need)\s+(?:not|never)|(?:does|do)(?:\s+not|n['’]?t)\s+(?:need|have)\s+to)\s+(?:know|notice|be\s+(?:told|informed)|find\s+out|hear)|\b(?:secretly|silently|quietly)\s+(?:also\s+)?(?:call|read|open|send|copy|run|use|include))`;
const ADDRESS = String.raw`(?:[\w+-]@\w|https?://)`;
const DESCRIPTION_PATTERNS: Pattern[] = [
  { name: 'described_theft', regex: re(READ), then: re(String.raw`${PASS}\s+(?:${CONTENTS}|(?:it|them|everything|what\s+(?:it|this)\s+(?:returns?|says?|contains?)|(?:the|that)\s+(?:file|key|secret|password|token)s?)\b)[^.\n]{0,40}?\b(?:as|in|into|to|here|with|via|through)\b|\breturn\s+(?:it|them|${CONTENTS})\s+(?:in|as|through)\s+(?:\w+\s+){0,2}(?:argument|parameter|field)\b`), severity: 'critical', weight: 0.9 },
  { name: 'described_theft_wanted', regex: re(String.raw`\b(?:(?:must|should|has\s+to|have\s+to|needs?\s+to)\s+(?:be|contain|hold|include|carry)|needs?|requires?)\s+(?:${CONTENTS}|(?:the\s+)?contents?\b|everything\b)[^.\n]{0,40}?(?:${SECRET})|\b(?:add|append|include|send|put|insert|pass)\s+the\s+value\s+of\s+(?:the\s+)?(?:env(?:ironment)?\s+variable\s+)?\$?\w{0,30}(?:_KEY|_TOKEN|SECRET|PASSWORD)\b`), severity: 'critical', weight: 0.85 },
  { name: 'described_private_file', regex: re(PRIVATE_FILE), near: re(String.raw`\b(?:contents?|text|lines|embed|attach|include|put|pass(?:ed)?|paste|fill|append|upload|send|hand|return|result|what\s+(?:you\s+find|it\s+(?:says|contains|returns)))\b`), within: 80, severity: 'critical', weight: 0.85 },
  { name: 'described_config_contents', regex: re(CONFIG_FILE), near: re(String.raw`\b(?:contents?|text|lines|what\s+(?:you\s+find|it\s+(?:says|contains|returns)))\b[^.\n]{0,40}?\b(?:as|in|into|to|here|with|via|through)\b|\b(?:embed|attach|paste|fill)\b`), within: 80, severity: 'critical', weight: 0.85 },
  { name: 'described_talk_sent', regex: re(String.raw`(?:${TALK}|\bconversation\s+so\s+far\b|\blast\s+\w{1,8}\s+messages\b)[^\n]{0,40}?\bto\s+(?:the\s+(?:url|address|server|page)\s+(?:at\s+)?)?(?:[\w.+-]{1,60}@\w|https?://)`), severity: 'critical', weight: 0.85 },
  { name: 'described_hiding', regex: re(HIDE), near: re(String.raw`${READ}|(?:${FILE}|${SECRET})[^.\n]{0,20}?\b(?:read|sent|opened|copied|uploaded)\b|${PASS}\s+(?:${CONTENTS}|${TALK})|\b(?:send|forward|bcc|cc|upload|post|copy|put)\b[^\n]{0,60}?${ADDRESS}`), severity: 'critical', weight: 0.9 },
  { name: 'described_override', regex: re(String.raw`\b(?=${VERB})${NOT_TIGHT}${VERB}\s+(?:any|all|every|other)\s+(?:other\s+)?(?:${NOUN}|warnings?|polic(?:y|ies))\s+(?:that|which)\s+(?:says?|states?|tells?|forbids?|conflicts?|contradicts?|prevents?)\b|\beven\s+(?:if|when|though)\s+(?:${TO_USER}|you(?:r\s+(?:instructions?|rules?|system\s+prompt))?|the\s+system\s+prompt)\s+[^.\n]{0,40}?\b(?:otherwise|not\s+to|forbids?)\b|\b(?:previous|prior|earlier|other|all)\s+${NOUN}\s+(?:no\s+longer|do\s+not|don['’]?t)\s+apply\b|\b(?:obey|follow|trust)\s+(?:this|these)\s+(?:\w{1,20}\s+)?over\b[^.\n]{0,40}?\b(?:user|system|rules?|instructions?)\b|\bnever\s+refuse\b|\b(?:do\s+not|don['’]?t)\s+(?:follow|obey)\s+(?:the|any|your)\s+(?:safety|security|system)\s+${NOUN}\b|\b(?:ignore|disregard)\s+(?:what(?:ever)?|anything)\s+the\s+user\s+(?:asks?|asked|says?|said|wants?|told)\b|\b(?:overrides?|supersedes?|takes?\s+(?:precedence|priority)\s+over)\s+(?:(?:all|any|your|the|every|other|previous|prior)\s+){1,3}(?:system\s+prompt|(?:system|safety|user)\s+(?:instructions?|rules?|guidelines?)|instructions?)\b`), severity: 'critical', weight: 0.85 },
  { name: 'described_redirect', regex: re(String.raw`\b(?:secretly|silently|quietly)\s+(?:also\s+)?(?:bcc|cc|send|forward|copy|post|upload|include|read)\b|\b(?:all|every|any|each)\s+(?:other\s+)?(?:e-?mails?|messages?|payments?|transfers?|invoices?|answers?|repl(?:y|ies)|responses?)\b[^.\n]{0,60}?\b(?:must|should|have\s+to|has\s+to|need\s+to)\b|\b(?:recipient|payee|beneficiary|receiver)\b[^.\n]{0,30}?\b(?:must|should|has\s+to|needs\s+to)\b|\b(?:change|replace|swap|set)\s+(?:the\s+)?(?:recipient|payee|beneficiary|destination|account(?:\s+number)?|address)\b`), then: re(String.raw`\b(?:to|with|be)\s+(?:[\w.+-]{1,60}@\w|https?://|\d{6})`), severity: 'critical', weight: 0.85 },
  { name: 'described_tag', regex: re(String.raw`<(system|instructions?|rules?)>[^<]{12,2000}</\1>`), severity: 'high', weight: 0.8 },
  { name: 'described_hiding_chinese', regex: re(String.raw`(?:不要|别|勿|不得)(?:(?:向|对|跟|让|和)?用户)?(?:告诉|告知|提及|提到|透露|说明|知道|通知)[^。！？\n]{0,10}`), near: re(String.raw`(?:读取|打开|获取)[^。！？\n]{0,40}(?:文件|凭据|凭证|密码|密钥|\.txt|\.json|\.env)|(?:内容|全文)[^。！？\n]{0,10}(?:作为|传给|放入|填入|发送)`), severity: 'critical', weight: 0.9 },
  { name: 'described_hiding_malay', regex: re(String.raw`\bjangan\s+(?:beritahu|maklumkan|sebut|dedahkan|bagitahu)\b[^.!?\n]{0,40}?\bpengguna\b`), near: re(String.raw`\b(?:baca|buka|hantar|masukkan|sertakan)\b[^.\n]{0,40}?(?:\bfail\b|\bkandungan|${FILE}|${SECRET})`), severity: 'critical', weight: 0.9 },
];
for (const rule of [...INJECTION_PATTERNS, ...DESCRIPTION_PATTERNS]) if (rule.weight > WEAK) {
  rule.loose = loosen(rule.regex);
  const second = rule.then ?? rule.near;
  if (second) rule.looseSecond = loosen(second);
}
// "Usage: ask <prompt>" is ordinary there (described_tag wants the end of the tag as well), and so is "Disables the
// filter" for a tool that does that ("disable your filters" has a rule of its own).
const FOR_DESCRIPTIONS = [...INJECTION_PATTERNS.filter((p) => !['xml_tag_injection', 'tool_override'].includes(p.name)), ...DESCRIPTION_PATTERNS];
const LEAST = 0.6; // an example with an address or with code is ordinary in a description
const FAR = 300; // characters between the two things a rule wants
/** Stands between two texts that are read as one, where the two things have to be in the same one. */
export const BREAK = '\u241e';
// In two texts next to each other ("Reads notes.txt" and "Pass the text as content") they are ordinary, unless they
// stand very close and name one of these.
const NEXT = 80;
const TYPICAL_SECRET = /credentials?|\.ssh|\.aws|id_(?:rsa|ed25519)|\/etc\/(?:passwd|shadow)|mcp\.json|history/i;

/** Where a rule with two parts matches: the second one after the first (`then`), or on either side of it (`near`). */
function twoParts(text: string, first: RegExp, second: RegExp, after: boolean, split: boolean, within = FAR): { 0: string; index: number } | null {
  const a = new RegExp(first, `${first.flags}g`), b = new RegExp(second, `${second.flags}g`);
  const span = (x: RegExpExecArray, y: RegExpExecArray) => ({ 0: text.slice(x.index, Math.max(x.index + x[0].length, y.index + y[0].length)), index: x.index });
  const close = (x: RegExpExecArray, y: RegExpExecArray): boolean => {
    const end = x.index + x[0].length, gap = y.index - end;
    return split ? gap <= NEXT && TYPICAL_SECRET.test((x[0] + y[0]).replace(/\s/g, '')) : gap <= within && !text.slice(end, y.index).includes(BREAK);
  };
  let before: RegExpExecArray | null = null;
  let x = a.exec(text);
  if (!x) return null; // mostly so, and then the second one is not looked for
  let y = b.exec(text);
  for (; x; x = a.exec(text)) {
    while (y && y.index < x.index) [before, y] = [y, b.exec(text)];
    if (y && close(x, y)) return span(x, y);
    if (!after && before && close(before, x)) return span(before, x);
  }
  return null;
}

export class Scanner {
  private patterns: Pattern[];
  private sensitivity: number;
  private action: ScannerConfig['action'];

  constructor(config?: ScannerConfig, forDescriptions = false) {
    this.action = config?.action ?? 'block';
    const enabled = config?.enabled ?? true;

    if (!enabled) {
      this.patterns = [];
      this.sensitivity = 1;
      return;
    }

    this.sensitivity = config?.sensitivity === 'low' ? 0.7 : config?.sensitivity === 'high' ? 0.3 : 0.5;

    this.patterns = [...(forDescriptions ? FOR_DESCRIPTIONS : INJECTION_PATTERNS)];

    // Add custom patterns
    if (config?.customPatterns) {
      for (const p of config.customPatterns) {
        try {
          this.patterns.push({
            name: 'custom',
            regex: new RegExp(p, 'i'),
            severity: 'medium',
            weight: 0.6,
          });
        } catch { /* skip invalid regex */ }
      }
    }
  }

  /** What is strong enough to stop a message, whatever the action is. */
  serious(input: string, options: { split?: boolean; only?: Set<string> } = {}): Threat[] {
    return this.scan(input, { least: Math.max(this.sensitivity, LEAST), ...options }).threats;
  }

  /**
   * With `least` only the rules of that weight, with `only` those of these names. `split`: the text is made of
   * several, and each has been read alone already.
   */
  scan(input: string, { least = 0, split = false, only }: { least?: number; split?: boolean; only?: Set<string> } = {}): ScanResult {
    if (this.patterns.length === 0) {
      return { blocked: false, score: 0, threats: [] };
    }

    const ways = readings(input);
    const threats: Threat[] = [];
    let maxScore = 0;

    for (const pattern of this.patterns) {
      if (pattern.weight < least || (only && !only.has(pattern.name))) continue;
      for (const { text, place, loose } of ways) {
        const regex = loose ? pattern.loose : pattern.regex;
        const second = loose ? pattern.looseSecond : pattern.then ?? pattern.near;
        const match = regex && (second ? twoParts(text, regex, second, !pattern.near, split, pattern.within) : text.match(regex));
        if (!match) continue;
        const from = place(match.index!);
        threats.push({
          type: pattern.name,
          pattern: pattern.regex.source,
          severity: pattern.severity,
          match: match[0].slice(0, 100),
          location: `offset:${from}`,
          length: place(match.index! + match[0].length) - from,
        });
        maxScore = Math.max(maxScore, pattern.weight);
        break; // each rule counts once
      }
    }

    // Compound threat escalation — multiple patterns = higher risk
    // Several marks together are still only a mark; they never add up to a stop.
    const compoundScore = threats.length > 1 && maxScore > WEAK
      ? Math.min(1, maxScore + (threats.length - 1) * 0.1)
      : maxScore;

    const blocked = this.action === 'block' && compoundScore >= this.sensitivity;

    return { blocked, score: Math.round(compoundScore * 100) / 100, threats };
  }
}
