"""Run the agent on one task: python -m demo_agent TASK_ID"""

import argparse
import os

import httpx

from demo_agent.client import FirewallClient
from demo_agent.graph import run_agent
from demo_agent.ollama import OllamaPlanner
from demo_agent.planner import RuleBasedPlanner


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m demo_agent")
    parser.add_argument("task_id")
    parser.add_argument("--ollama-model", help="use this local Ollama model to plan")
    parser.add_argument(
        "--wait", type=float, default=0, help="seconds to wait for a person to approve a call"
    )
    args = parser.parse_args()

    planner = RuleBasedPlanner()
    if args.ollama_model:
        ollama_url = os.environ.get("OLLAMA_URL", "http://localhost:11434")
        planner = OllamaPlanner(args.ollama_model, httpx.Client(base_url=ollama_url, timeout=120))
    url = os.environ.get("FIREWALLAGENT_URL", "http://localhost:8000")
    with FirewallClient(url, os.environ["FIREWALLAGENT_AGENT_KEY"], args.wait) as firewall:
        print(run_agent(firewall, planner, args.task_id))


if __name__ == "__main__":
    main()
