"""
Model Registry Helpers
======================

Stores the current promoted supervised model artifact plus metadata so
the streaming path can load a stable default model.
"""

from __future__ import annotations

import json
import os
import shutil
from datetime import datetime, timezone
from typing import Any


REGISTRY_DIR = os.path.join(os.path.dirname(__file__), "output", "model_registry")
LATEST_MODEL_PATH = os.path.join(REGISTRY_DIR, "latest_model.joblib")
REGISTRY_FILE = os.path.join(REGISTRY_DIR, "registry.json")
EVENT_LOG_FILE = os.path.join(REGISTRY_DIR, "events.jsonl")


def _ensure_registry_dir() -> None:
    os.makedirs(REGISTRY_DIR, exist_ok=True)


def register_model(model_path: str, metadata: dict[str, Any]) -> dict[str, Any]:
    """Promote a trained model artifact to the latest-model slot."""
    _ensure_registry_dir()

    shutil.copy2(model_path, LATEST_MODEL_PATH)
    record = {
        "registered_at": datetime.now(timezone.utc).isoformat(),
        "model_path": os.path.abspath(model_path),
        "latest_model_path": LATEST_MODEL_PATH,
        "metadata": metadata,
    }

    with open(REGISTRY_FILE, "w") as f:
        json.dump(record, f, indent=2)

    with open(EVENT_LOG_FILE, "a") as f:
        f.write(json.dumps({"event": "register_model", **record}) + "\n")

    return record


def load_registry() -> dict[str, Any]:
    try:
        with open(REGISTRY_FILE) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def latest_model_path() -> str | None:
    if os.path.exists(LATEST_MODEL_PATH):
        return LATEST_MODEL_PATH
    registry = load_registry()
    path = registry.get("latest_model_path")
    if path and os.path.exists(path):
        return path
    return None


def log_event(event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    _ensure_registry_dir()
    record = {
        "event_type": event_type,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": payload,
    }
    with open(EVENT_LOG_FILE, "a") as f:
        f.write(json.dumps(record) + "\n")
    return record
