"""Tool selection evals: does the model pick the right tool with the right arguments?

Starts the real server over stdio to get the tools exactly as a client sees them, and
for each case in cases.json asks the model what it would do. It runs no tool: it only
compares the choice (and the arguments the case specifies) with what is expected.
Negative cases (expectTool: null) check that the tools are not over-called.
The same question can get different answers, so each one is asked several times.

Usage:  uv run --group evals python evals/run.py [--model claude-haiku-5-5] [--trials 5]
        after `ant auth login`, or with ANTHROPIC_API_KEY set
"""

import argparse
import asyncio
import json
from collections import Counter
from pathlib import Path
from typing import Any

import anthropic
from mcp import Client, StdioServerParameters

CASES = json.loads((Path(__file__).parent / "cases.json").read_text())
PARALLEL = 16


async def load_tools() -> list[dict[str, Any]]:
    server = StdioServerParameters(command="uv", args=["run", "what-can-it-reach-mcp"])
    async with Client(server) as mcp:
        tools = (await mcp.list_tools()).tools
    return [{"name": t.name, "description": t.description or "", "input_schema": t.input_schema} for t in tools]


async def main() -> int:
    parser = argparse.ArgumentParser(description="Does the model pick the right tool with the right arguments?")
    parser.add_argument("--model", default="claude-haiku-5-5")
    parser.add_argument("--trials", type=int, default=5, help="times each question is asked")
    args = parser.parse_args()
    if args.trials < 1:
        parser.error("--trials must be at least 1")
    tools = await load_tools()
    limit = asyncio.Semaphore(PARALLEL)
    tokens: Counter[str] = Counter()

    async def ask(client: anthropic.AsyncAnthropic, case: dict[str, Any]) -> tuple[bool, str]:
        async with limit:
            # max_tokens leaves room for thinking, which is on by default and counts towards the limit.
            resp = await client.messages.create(
                model=args.model, max_tokens=4096, tools=tools, messages=[{"role": "user", "content": case["prompt"]}]
            )
        tokens.update(input=resp.usage.input_tokens, output=resp.usage.output_tokens)
        call = next((b for b in resp.content if b.type == "tool_use"), None)
        got_tool, got_args = (call.name, call.input) if call else (None, {})
        args_ok = all(got_args.get(k) == v for k, v in case.get("expectArgs", {}).items())
        # A cut-off or refused answer has no tool call either: it must not pass a negative case.
        ok = resp.stop_reason in ("end_turn", "tool_use") and got_tool == case["expectTool"] and args_ok
        return ok, f"{got_tool} {json.dumps(got_args)} ({resp.stop_reason})"

    async with anthropic.AsyncAnthropic(max_retries=5) as client:
        try:
            answers = await asyncio.gather(*(ask(client, case) for case in CASES for _ in range(args.trials)))
        except anthropic.AnthropicError as err:  # without every answer there is no percentage to report
            print(f"No result: {err}")
            return 1
    for i, case in enumerate(CASES):
        rows = answers[i * args.trials : (i + 1) * args.trials]
        print(f"{sum(ok for ok, _ in rows)}/{args.trials}  {case['prompt']}")
        wrong = Counter(got for ok, got in rows if not ok)
        if wrong:
            print(f"     expected: {case['expectTool']} {json.dumps(case.get('expectArgs', {}))}")
        for got, times in wrong.most_common():
            print(f"     got {times}x: {got}")
    hits = sum(ok for ok, _ in answers)
    print(f"\n{args.model}: {hits}/{len(answers)} right ({hits / len(answers):.0%}), {len(CASES)} questions")
    print(f"Tokens: {tokens['input']} in, {tokens['output']} out")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
