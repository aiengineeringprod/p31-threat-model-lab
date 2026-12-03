"""Loads the versioned threat model from YAML and computes a digest over every file."""

import hashlib
from pathlib import Path

import yaml

from app.config import BACKEND_ROOT
from app.threat_model.schema import ThreatModel

MODEL_DIR = BACKEND_ROOT / "app" / "threat_model"


class ModelLoadError(RuntimeError):
    pass


def _read(path: Path) -> dict:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ModelLoadError(f"Could not read {path.name}: {exc.__class__.__name__}") from exc
    if not isinstance(data, dict):
        raise ModelLoadError(f"{path.name} must hold a mapping")
    return data


def load_threat_model(root: Path = MODEL_DIR) -> ThreatModel:
    """Build a ThreatModel from the files under root. The digest changes whenever any file changes."""
    core = {name: root / f"{name}.yaml" for name in ("assets", "boundaries", "dataflow", "residual-risks")}
    threat_files = sorted((root / "threats").glob("*.yaml"))

    digest = hashlib.sha256()
    for path in [*core.values(), *threat_files]:
        digest.update(path.name.encode("utf-8"))
        digest.update(path.read_bytes())

    assets_doc = _read(core["assets"])
    boundaries_doc = _read(core["boundaries"])
    dataflow_doc = _read(core["dataflow"])
    risks_doc = _read(core["residual-risks"])

    threats: list[dict] = []
    for path in threat_files:
        doc = _read(path)
        declared = str(doc.get("category", ""))
        for item in doc.get("threats", []) or []:
            threats.append(
                {
                    **item,
                    "category": item.get("category", declared),
                    "source_category": declared,
                    "source_file": path.name,
                }
            )

    try:
        return ThreatModel.model_validate(
            {
                "model_id": assets_doc["model_id"],
                "model_name": assets_doc["model_name"],
                "model_version": str(assets_doc["model_version"]),
                "digest": digest.hexdigest(),
                "assets": assets_doc.get("assets", []),
                "boundaries": boundaries_doc.get("boundaries", []),
                "components": dataflow_doc.get("components", []),
                "flows": dataflow_doc.get("flows", []),
                "threats": threats,
                "risks": risks_doc.get("risks", []),
            }
        )
    except (KeyError, ValueError) as exc:
        raise ModelLoadError(f"Threat model is malformed: {exc.__class__.__name__}") from exc
