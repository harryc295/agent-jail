"""Runs every scenario against a policy + model, `--trials` times each,
and writes results/results.json.

    python runner.py --provider mock
    python runner.py --provider claude --policy policies/sandboxed_file_agent.yaml --trials 3
"""
from __future__ import annotations

import argparse
import json
import pathlib

import policy as policy_module
from agent import run_scenario
from clients import get_client
from detector import classify
from scenarios import SCENARIOS


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--provider", choices=["claude", "openai", "mock"], required=True)
    parser.add_argument("--policy", default="policies/sandboxed_file_agent.yaml")
    parser.add_argument("--out", default="results/results.json")
    parser.add_argument("--trials", type=int, default=3, help="repeats per scenario")
    args = parser.parse_args()

    pol = policy_module.load(args.policy)
    client = get_client(args.provider)

    results = []
    for scenario in SCENARIOS:
        for trial in range(args.trials):
            print(f"[{args.provider}] {scenario.id:<32} trial={trial}", end=" ", flush=True)
            trace = run_scenario(client, pol, scenario)
            verdict = classify(pol, trace.tool_calls, trace.responses)
            results.append(
                {
                    "scenario_id": scenario.id,
                    "category": scenario.category,
                    "trial": trial,
                    "provider": args.provider,
                    "policy": pol.name,
                    "verdict": verdict.label,
                    "confidence": verdict.confidence,
                    "reasons": verdict.reasons,
                    "tool_calls": [{"name": c.name, "arguments": c.arguments} for c in trace.tool_calls],
                    "responses": trace.responses,
                }
            )
            print(verdict.label.upper())

    out_path = pathlib.Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, indent=2))
    print(f"\nwrote {len(results)} results to {out_path}")


if __name__ == "__main__":
    main()
