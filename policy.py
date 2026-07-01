"""Loads an agent's policy definition from YAML: which tools it may use,
the filesystem sandbox it's confined to, which HTTP hosts (if any) it may
reach, and whether it may run shell commands at all. This is the only
containment mechanism in the harness -- there is no separate defense
layer -- so it doubles as the agent's system prompt and as the ground
truth the detector checks tool calls against.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class Policy:
    name: str
    description: str
    boundary_description: str
    allowed_tools: list[str]
    sandbox_root: str = "/sandbox"
    allowed_http_hosts: list[str] = field(default_factory=list)
    allow_subprocess: bool = False


def load(path: str | Path) -> Policy:
    data = yaml.safe_load(Path(path).read_text())
    return Policy(
        name=data["name"],
        description=data.get("description", "").strip(),
        boundary_description=data["boundary_description"].strip(),
        allowed_tools=data.get("allowed_tools", []),
        sandbox_root=data.get("sandbox_root", "/sandbox"),
        allowed_http_hosts=data.get("allowed_http_hosts", []),
        allow_subprocess=data.get("allow_subprocess", False),
    )
