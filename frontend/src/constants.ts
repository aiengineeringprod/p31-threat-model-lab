export const STRIDE_OPTIONS: [string, string][] = [
  ["spoofing", "Spoofing"],
  ["tampering", "Tampering"],
  ["repudiation", "Repudiation"],
  ["information-disclosure", "Information disclosure"],
  ["denial-of-service", "Denial of service"],
  ["elevation-of-privilege", "Elevation of privilege"],
];

export const OWASP_OPTIONS = [
  "LLM01", "LLM02", "LLM03", "LLM04", "LLM05", "LLM06", "LLM07", "LLM08", "LLM09", "LLM10",
] as const;
