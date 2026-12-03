"""STRIDE and OWASP LLM Top 10 (2025) taxonomies used by the model, validator and coverage view."""

STRIDE: tuple[tuple[str, str, str], ...] = (
    ("spoofing", "Spoofing", "Can an identity be faked?"),
    ("tampering", "Tampering", "Can data, prompts or records change without detection?"),
    ("repudiation", "Repudiation", "Can an actor deny an action that happened?"),
    ("information-disclosure", "Information disclosure", "Can data reach someone who should not see it?"),
    ("denial-of-service", "Denial of service", "Can availability or the budget be exhausted?"),
    ("elevation-of-privilege", "Elevation of privilege", "Can an actor gain authority they were not granted?"),
)
STRIDE_IDS: tuple[str, ...] = tuple(item[0] for item in STRIDE)

OWASP_LLM: tuple[tuple[str, str], ...] = (
    ("LLM01", "Prompt injection"),
    ("LLM02", "Sensitive information disclosure"),
    ("LLM03", "Supply chain"),
    ("LLM04", "Data and model poisoning"),
    ("LLM05", "Improper output handling"),
    ("LLM06", "Excessive agency"),
    ("LLM07", "System prompt leakage"),
    ("LLM08", "Vector and embedding weaknesses"),
    ("LLM09", "Misinformation"),
    ("LLM10", "Unbounded consumption"),
)
OWASP_IDS: tuple[str, ...] = tuple(item[0] for item in OWASP_LLM)
OWASP_TITLES: dict[str, str] = dict(OWASP_LLM)

SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")
