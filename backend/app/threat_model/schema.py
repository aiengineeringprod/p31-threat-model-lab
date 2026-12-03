"""Records loaded from the versioned model files. Values are checked by the validator, not by the loader.

The loader accepts any string for severity or category so that a bad value is reported as a finding,
not as a crash. Unknown keys are still refused.
"""

from pydantic import BaseModel, ConfigDict, Field


class _Record(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class Mitigation(_Record):
    id: str
    control: str
    test_ref: str = ""


class Threat(_Record):
    id: str
    title: str
    severity: str
    category: str
    owasp_llm: list[str] = Field(default_factory=list)
    assets: list[str] = Field(default_factory=list)
    boundaries: list[str] = Field(default_factory=list)
    flows: list[str] = Field(default_factory=list)
    components: list[str] = Field(default_factory=list)
    scenario: str = ""
    mitigations: list[Mitigation] = Field(default_factory=list)
    # Set by the loader from the file the threat came from. Empty for drafted proposals.
    source_category: str = ""
    source_file: str = ""


class Asset(_Record):
    id: str
    name: str
    classification: str
    description: str


class Zone(_Record):
    x: int
    y: int
    w: int
    h: int


class Boundary(_Record):
    id: str
    name: str
    description: str
    zone: Zone
    trust: str


class Component(_Record):
    id: str
    name: str
    kind: str
    boundary: str
    x: int
    y: int


class Flow(_Record):
    id: str
    from_: str = Field(alias="from")
    to: str
    label: str
    crosses: list[str] = Field(default_factory=list)
    data: str = ""


class ResidualRisk(_Record):
    id: str
    title: str
    threat_ids: list[str]
    rationale: str
    owner_role: str
    review_by: str
    human_path: str


class ThreatModel(_Record):
    model_id: str
    model_name: str
    model_version: str
    digest: str = ""
    assets: list[Asset] = Field(default_factory=list)
    boundaries: list[Boundary] = Field(default_factory=list)
    components: list[Component] = Field(default_factory=list)
    flows: list[Flow] = Field(default_factory=list)
    threats: list[Threat] = Field(default_factory=list)
    risks: list[ResidualRisk] = Field(default_factory=list)

    def threat(self, threat_id: str) -> Threat | None:
        return next((item for item in self.threats if item.id == threat_id), None)
