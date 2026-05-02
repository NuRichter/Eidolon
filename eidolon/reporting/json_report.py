from __future__ import annotations

import json
import os
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any

from eidolon.core.utils import ok


def _safe_asdict(obj: Any) -> Any:
    if hasattr(obj, "__dataclass_fields__"):
        return {k: _safe_asdict(v) for k, v in asdict(obj).items()}
    if isinstance(obj, list):
        return [_safe_asdict(i) for i in obj]
    if isinstance(obj, dict):
        return {k: _safe_asdict(v) for k, v in obj.items()}
    return obj


def write_json(
    target: str,
    data: dict[str, Any],
    output_dir: str = "reports",
) -> str:
    os.makedirs(output_dir, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_target = target.replace(".", "_").replace("/", "_")
    path = os.path.join(output_dir, f"eidolon_{safe_target}_{ts}.json")

    payload = {
        "meta": {
            "tool": "eidolon",
            "version": "1.0.0",
            "generated": datetime.now(timezone.utc).isoformat(),
            "target": target,
        },
        "results": _safe_asdict(data),
    }

    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, default=str)

    ok(f"JSON report -> {path}")
    return path
