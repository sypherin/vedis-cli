import type { ScannerConfig, ScanResult, Threat } from '../types.js';
import { replaceEach } from './replace.js';

interface Pattern {
  name: string;
  regex: RegExp;
  loose?: RegExp;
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
for (const rule of INJECTION_PATTERNS) if (rule.weight > WEAK) rule.loose = loosen(rule.regex);

export class Scanner {
  private patterns: Pattern[];
  private sensitivity: number;
  private action: ScannerConfig['action'];

  constructor(config?: ScannerConfig) {
    this.action = config?.action ?? 'block';
    const enabled = config?.enabled ?? true;

    if (!enabled) {
      this.patterns = [];
      this.sensitivity = 1;
      return;
    }

    this.sensitivity = config?.sensitivity === 'low' ? 0.7 : config?.sensitivity === 'high' ? 0.3 : 0.5;

    this.patterns = [...INJECTION_PATTERNS];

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

  scan(input: string): ScanResult {
    if (this.patterns.length === 0) {
      return { blocked: false, score: 0, threats: [] };
    }

    const ways = readings(input);
    const threats: Threat[] = [];
    let maxScore = 0;

    for (const pattern of this.patterns) {
      for (const { text, place, loose } of ways) {
        const match = loose ? pattern.loose && text.match(pattern.loose) : text.match(pattern.regex);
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
