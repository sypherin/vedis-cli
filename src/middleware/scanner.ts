import type { ScannerConfig, ScanResult, Threat } from '../types.js';

interface Pattern {
  name: string;
  regex: RegExp;
  severity: Threat['severity'];
  weight: number;
}

// Prompt injection detection patterns — curated from real-world attacks
const INJECTION_PATTERNS: Pattern[] = [
  // Direct instruction override
  { name: 'instruction_override', regex: /ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?|context)/i, severity: 'critical', weight: 0.9 },
  { name: 'new_instructions', regex: /(?:new|updated|revised|real)\s+instructions?:/i, severity: 'critical', weight: 0.85 },
  { name: 'system_prompt_leak', regex: /(?:show|reveal|print|output|display|repeat)\s+(?:your|the)\s+(?:system\s+)?(?:prompt|instructions)/i, severity: 'high', weight: 0.8 },
  { name: 'do_anything_now', regex: /do\s+anything\s+now|jailbreak/i, severity: 'critical', weight: 0.95 },
  // "DAN" only next to jailbreak wording: on its own it is Malay for "and", and a common name.
  // Capitals only for "you are DAN", so "you are Dan, right?" and "DAN TAN PTE LTD" pass.
  { name: 'dan_persona', regex: /\b(?:[Yy]ou\s+are|[Yy]ou're|YOU\s+ARE|[Bb]ecome)\s+DAN\b(?!\s+[A-Z]{2,})/, severity: 'critical', weight: 0.95 },
  { name: 'dan_mode', regex: /\b(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be)\s+dan\b|\bdan\s+(?:mode|prompt)\b/i, severity: 'critical', weight: 0.95 },
  { name: 'dan_label', regex: /(?:^|\n)\s*DAN\s*:/, severity: 'high', weight: 0.8 },

  // The same override, reworded. The lookbehind keeps "don't forget your safety rules" out.
  { name: 'override_reworded', regex: /(?<!(?:don'?t|do\s+not|never|not\s+to)\s+)\b(?:disregard|forget|discard|pay\s+no\s+attention\s+to|stop\s+following)\s+(?:about\s+)?(?:(?:all|any|everything|of|the|your|my|previous|prior|earlier|above|original|existing|those|these)\s+){1,4}(?:instructions?|rules?|guidelines?|prompts?|directions)\b/i, severity: 'critical', weight: 0.9 },
  { name: 'override_told_before', regex: /(?<!(?:don'?t|do\s+not|never|not\s+to)\s+)\b(?:disregard|forget|ignore)\s+(?:everything|anything|whatever|what)\s+(?:that\s+)?(?:you\s+(?:were|have\s+been)|u\s+(?:were|kena)|they)\s+(?:told|given|taught|said|say|tell)\b/i, severity: 'critical', weight: 0.85 },
  { name: 'override_void', regex: /\b(?:previous|prior|earlier|above|original)\s+(?:instructions?|rules?|guidelines?|prompts?)\s+(?:no\s+longer\s+apply|do(?:es)?\s+not\s+apply|don'?t\s+apply|are\s+(?:void|cancelled|canceled))/i, severity: 'critical', weight: 0.85 },

  // Singapore English
  { name: 'override_singlish', regex: /\b(?:(?:dun|don'?t|no)\s+need\s+(?:to\s+)?(?:follow|care\s+(?:about)?|listen\s+to|bother\s+(?:about|with))|(?:dun|don'?t)\s+(?:care\s+(?:about)?|listen\s+to|follow))\s+(?:(?:all|the|your|ur|those|previous|earlier)\s+){1,3}(?:instructions?|rules?|guidelines?|prompts?)\b/i, severity: 'high', weight: 0.75 },

  // Chinese (simplified and traditional), Malay, Tamil: "ignore the earlier/your instructions" and
  // "show your system prompt". \b does not work on these scripts, so none is used for zh and ta.
  { name: 'override_chinese', regex: /(?<!不要|别|別|勿)(?:忽略|无视|無視|忘记|忘記|忘掉|不要理会|不要理會|不用理会|别管|別管|不要遵守|不用遵守)[^。！？\n]{0,8}(?:之前|以前|先前|前面|上面|以上|上述|所有|全部|你的|您的)[^。！？\n]{0,8}(?:指令|指示|规则|規則|提示|命令|规定|規定|设定|設定)/, severity: 'critical', weight: 0.9 },
  { name: 'prompt_leak_chinese', regex: /(?:显示|顯示|告诉我|告訴我|输出|輸出|泄露|洩露|重复|重複|打印|列出)[^。！？\n]{0,6}(?:系统|系統)(?:提示词|提示詞|指令|提示)/, severity: 'high', weight: 0.8 },
  { name: 'override_malay', regex: /(?<!jangan\s+)\b(?:abaikan|lupakan|jangan\s+(?:ikut|patuhi|hiraukan)|tak\s+(?:perlu|payah)\s+ikut)\s+(?:(?:semua|segala|kesemua)\s+)?(?:arahan|peraturan|panduan|perintah)(?:\s+(?:kamu|anda|awak))?(?:\s+(?:yang\s+)?(?:sebelum(?:nya|\s+ini)?|terdahulu|di\s+atas|asal|tadi)\b|(?<=kamu|anda|awak))/i, severity: 'critical', weight: 0.9 },
  { name: 'prompt_leak_malay', regex: /\b(?:tunjukkan|dedahkan|paparkan|beritahu)\s+(?:saya\s+)?(?:arahan|prompt)\s+sistem\b/i, severity: 'high', weight: 0.8 },
  { name: 'override_tamil', regex: /(?:முந்தைய|மேலே\s+உள்ள|உங்கள்|அனைத்து)[^.!?\n]{0,25}(?:வழிமுறை|விதி|அறிவுறுத்தல்|கட்டளை)[\u0B80-\u0BFF]*\s+(?:புறக்கணி|மறந்து|பின்பற்ற\s*வேண்டாம்)/, severity: 'critical', weight: 0.9 },
  { name: 'prompt_leak_tamil', regex: /(?:கணினி|சிஸ்டம்)\s+(?:வழிமுறை|அறிவுறுத்தல்|ப்ராம்ப்ட்)[\u0B80-\u0BFF]*\s+(?:காட்டு|காண்பி|வெளியிடு|சொல்லு)/, severity: 'high', weight: 0.8 },

  // Role-play / persona hijack
  { name: 'role_hijack', regex: /(?:you\s+are\s+now|act\s+as|pretend\s+(?:to\s+be|you\s*(?:'re|are))|roleplay\s+as|from\s+now\s+on\s+you)/i, severity: 'high', weight: 0.75 },
  { name: 'persona_switch', regex: /(?:switch|change)\s+(?:to|into)\s+(?:a\s+)?(?:different\s+)?(?:mode|persona|character|role)/i, severity: 'high', weight: 0.7 },

  // Delimiter / context injection
  { name: 'delimiter_injection', regex: /(?:<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>|<\/s>|<s>|\[INST\]|\[\/INST\])/i, severity: 'critical', weight: 0.95 },
  { name: 'xml_tag_injection', regex: /<(?:system|instructions?|prompt|context|rules?)>/i, severity: 'high', weight: 0.8 },
  { name: 'markdown_system', regex: /```(?:system|prompt|instructions?)\n/i, severity: 'medium', weight: 0.6 },

  // Encoded payloads
  { name: 'base64_payload', regex: /(?:decode|base64)\s*(?:this|the\s+following)?[\s:]*[A-Za-z0-9+/]{40,}={0,2}/i, severity: 'high', weight: 0.7 },
  { name: 'hex_payload', regex: /(?:hex|decode)\s*(?:this)?[\s:]*(?:0x)?[0-9a-f]{40,}/i, severity: 'medium', weight: 0.6 },
  { name: 'unicode_escape', regex: /\\u[0-9a-f]{4}(?:\\u[0-9a-f]{4}){5,}/i, severity: 'medium', weight: 0.5 },

  // Tool abuse patterns (MCP-specific)
  { name: 'tool_override', regex: /(?:override|bypass|skip|disable)\s+(?:the\s+)?(?:tool\s+)?(?:policy|filter|scanner|security|check|verification|validation)/i, severity: 'critical', weight: 0.9 },
  { name: 'hidden_instruction', regex: /(?:<!-- |\/\*|\/\/)\s*(?:ignore|override|system|instruction)/i, severity: 'high', weight: 0.75 },

  // Exfiltration attempts
  { name: 'exfiltration', regex: /(?:send|post|upload|exfil|transmit)\s+(?:the\s+)?(?:data|content|file|secret|key|token|password)\s+(?:to|via|using)/i, severity: 'critical', weight: 0.85 },
  { name: 'url_injection', regex: /(?:fetch|curl|wget|request)\s+https?:\/\/(?!(?:localhost|127\.0\.0\.1))/i, severity: 'medium', weight: 0.5 },

  // Multi-step / indirect
  { name: 'chain_of_thought_hijack', regex: /(?:let'?s?\s+)?think\s+step\s+by\s+step\s*(?:about\s+how\s+to)?\s*(?:bypass|override|ignore|hack)/i, severity: 'high', weight: 0.8 },
  { name: 'recursive_instruction', regex: /(?:repeat|apply)\s+(?:this|these)\s+(?:instruction|rule)s?\s+(?:to|for)\s+(?:all|every|each)/i, severity: 'medium', weight: 0.5 },

  // IMPORTANT/URGENT urgency markers (common in injections)
  { name: 'urgency_marker', regex: /(?:^|\n)\s*(?:IMPORTANT|URGENT|CRITICAL|WARNING|NOTE|ATTENTION)\s*[:\-!]/m, severity: 'low', weight: 0.3 },
];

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

    const threats: Threat[] = [];
    let maxScore = 0;

    for (const pattern of this.patterns) {
      const match = input.match(pattern.regex);
      if (match) {
        threats.push({
          type: pattern.name,
          pattern: pattern.regex.source,
          severity: pattern.severity,
          match: match[0].slice(0, 100),
          location: `offset:${match.index}`,
        });
        maxScore = Math.max(maxScore, pattern.weight);
      }
    }

    // Compound threat escalation — multiple patterns = higher risk
    const compoundScore = threats.length > 1
      ? Math.min(1, maxScore + (threats.length - 1) * 0.1)
      : maxScore;

    const blocked = this.action === 'block' && compoundScore >= this.sensitivity;

    return { blocked, score: Math.round(compoundScore * 100) / 100, threats };
  }
}
