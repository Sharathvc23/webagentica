"""Write the source tree of a NANDA chapter's agent.pkg.

    python3 scripts/nanda/chapter_package.py \
        --snapshot chapter.json \
        --origin https://runtime.stellarminds.ai \
        --agent-path /api/agents/<agent-id> \
        --out agents/nanda-chapter

The package asks one question of a chapter agent hosted on a nandatown-oss
runtime and returns its answer, with the chapter's did and the SHA-256 of the
signed facts the answer came from. It declares no model task: the chapter
agent answers with the runtime's model. The person's runtime decides
everything else, as for any package: whether to trust the publisher, whether
to grant the network permission, which implementation serves the tool, and
which credential (if any) that implementation sends.

The endpoint is fixed into the signed tool declaration, so the origin and the
agent's path on the runtime are build parameters. ``--snapshot`` is the
chapter agent's ``src/chapter.json``: its verified join document names the
chapter, and its facts hash is checked again against every answer
(``source.json``).

``--fixture-answer`` records one real answer for the offline fixture run; a
fixture run replays it and calls nothing.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

SCHEMA = "https://json-schema.org/draft/2020-12/schema"
TOOL_ID = "ask-chapter"
MAX_QUESTION = 2000
MAX_ANSWER = 4000


def dump(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8")


def schemas(chapter_did: str, facts_sha256: str) -> dict[str, dict]:
    question = {"type": "string", "minLength": 1, "maxLength": MAX_QUESTION}
    answer = {
        "$schema": SCHEMA,
        "type": "object",
        "properties": {
            "answer": {"type": "string", "minLength": 1,
                       "maxLength": MAX_ANSWER},
            "chapter": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "maxLength": 200},
                    # Pinned: an answer that names another chapter is refused.
                    "did": {"const": chapter_did},
                    "url": {"type": "string", "maxLength": 300},
                },
                "required": ["name", "did", "url"],
                "additionalProperties": False,
            },
            # Pinned: an answer from facts other than the signed snapshot this
            # package was built against is refused.
            "facts_sha256": {"const": facts_sha256},
        },
        "required": ["answer", "chapter", "facts_sha256"],
        "additionalProperties": False,
    }
    return {
        "input": {"$schema": SCHEMA, "type": "object",
                  "properties": {"question": question},
                  "required": ["question"], "additionalProperties": False},
        "ask": {"$schema": SCHEMA, "type": "object",
                "properties": {"question": question},
                "required": ["question"], "additionalProperties": False},
        "answer": answer,
        "state": {"$schema": SCHEMA, "type": "object",
                  "properties": {
                      "question": question,
                      "answer": {"anyOf": [{"$ref": "answer.schema.json"},
                                           {"type": "null"}]}},
                  "required": ["question", "answer"],
                  "additionalProperties": False},
    }


def build(snapshot: dict, origin: str, agent_path: str, version: str,
          fixture_question: str, fixture_answer: str | None) -> dict[str, object]:
    facts = snapshot["facts"]
    join = snapshot["join_document"]["payload"]
    chapter_did, facts_sha256 = facts["chapter_did"], snapshot["sha256"]
    parts = urlsplit(origin)
    if parts.scheme != "https" or parts.path not in ("", "/") or parts.port:
        raise SystemExit("--origin is https://host with no path or port")
    host = parts.hostname
    endpoint = f"https://{host}{agent_path.rstrip('/')}/api/v1/ask"
    name = facts["chapter_name"]
    slug = facts["chapter_id"]

    manifest = {
        "spec_version": "0.1",
        "package_id": f"org.projectnanda.chapter.{slug}",
        "name": name,
        "version": version,
        "description": (f"Ask {name} a question. The chapter's agent, hosted on"
                         " a nandatown-oss runtime, answers from the chapter's"
                         " own signed join document; every answer names the"
                         " chapter's did and the hash of the facts it used."),
        "publisher": {"id": f"nanda-chapter-{slug}",
                      "name": f"{name} (package publisher)"},
        "created_at": snapshot["fetched_at"],
        "runtime": {"api": "agentpkg-runtime-v0", "minimum_version": "0.7.0"},
        "capabilities": [],
        "entrypoint": "workflow.v0",
        "graph": "graph.json",
        "policy": "policy/policy.json",
        "skills": [],
        "tools": [{"id": TOOL_ID, "path": f"tools/{TOOL_ID}.tool.json"}],
        "schemas": [{"id": s, "path": f"schemas/{s}.schema.json"}
                    for s in ("input", "ask", "answer", "state")],
        "model_requirements": {"tasks": [], "routing": "host",
                               "fallback_policy": "deny", "extensions": {}},
        "evals": [],
        "attestations": [],
        "dependencies": [],
        "update": {"channel": "local", "locator": None},
        "extensions": {},
    }
    tool = {
        "spec_version": "0.1",
        "id": TOOL_ID,
        "version": "0.1.0",
        "description": (f"Ask {name}'s agent one question. One JSON POST of"
                        ' {"question"}; the answer comes back with the'
                        " chapter's did and the facts hash."),
        "execution": "remote",
        "binding": "nanda.chapter.ask",
        "endpoint": endpoint,
        "method": "POST",
        "input_schema": "schemas/ask.schema.json",
        "output_schema": "schemas/answer.schema.json",
        "permissions": ["network.chapter"],
        "domains": [host],
        "timeout_seconds": 60,
        "retries": 0,
        "side_effects": "read",
        "approval_required": False,
        "extensions": {},
    }
    policy = {
        "spec_version": "0.1",
        "permissions": [
            {"id": "memory.session", "kind": "memory",
             "description": "The question and the answer, for this run only.",
             "required": True, "resources": ["session"]},
            {"id": "network.chapter", "kind": "network",
             "description": (f"Ask {name}'s agent on its runtime ({host})."
                             " The question is sent there; nothing else is."),
             "required": True, "resources": [host]},
            # A browser runtime prepares a run plan only for a package that
            # requests a model route. This package makes no model call (it
            # declares no model task, and its one worker has a zero token
            # budget), so the grant binds a route the run never uses.
            {"id": "model.route", "kind": "model",
             "description": ("Bind a model route for the run. This package"
                             " makes no model call: the answer comes from"
                             " the chapter's agent, on its runtime."),
             "required": True, "resources": ["host-router"]},
        ],
        "network": {"allowed_domains": [host], "https_only": True,
                    "allow_redirects": False},
        "memory": {"scope": "session", "retention": "session",
                   "raw_documents": False,
                   "state_schema": "schemas/state.schema.json",
                   "sharing": "explicit_views"},
        "budget": {"estimated_tokens": 0, "hard_tokens": 1,
                   "max_remote_calls": 1,
                   "max_calls_per_tool": {TOOL_ID: 1},
                   "max_parallel_workers": 1, "estimated_cost_usd": None,
                   "approval_threshold_tokens": None},
        "delegation": {"max_depth": 1,
                       "approved_roles": ["Asker"],
                       "allow_remote": False},
        "extensions": {},
    }
    graph = {
        "spec_version": "0.1",
        "profile": "workflow.v0",
        "coordinator": "Coordinator",
        "workers": [
            {"id": "Coordinator", "kind": "packaged", "skills": [],
             "tools": [], "max_instances": 1,
             "budget": {"tokens": 0, "remote_calls": 0},
             "state_read": ["question", "answer"], "state_write": []},
            {"id": "Asker", "kind": "packaged", "skills": [],
             "tools": [TOOL_ID], "max_instances": 1,
             "budget": {"tokens": 0, "remote_calls": 1},
             "state_read": ["question"], "state_write": ["answer"]},
        ],
        "input_schema": "schemas/input.schema.json",
        "output_schema": "schemas/answer.schema.json",
        "initial_state": {"object": {
            "question": {"from": "input", "path": "/question"},
            "answer": {"literal": None}}},
        "deadline_seconds": 120,
        "nodes": [
            {"id": "ask", "type": "tool", "worker": "Asker", "tool": TOOL_ID,
             "input": {"object": {"question": {"from": "state",
                                               "path": "/question"}}},
             "output_schema": "schemas/answer.schema.json",
             "timeout_seconds": 60, "depends_on": [],
             "writes": {"/answer": {"from": "result", "path": ""}}},
            {"id": "output", "type": "output", "worker": "Coordinator",
             "input": {"from": "state", "path": "/answer"},
             "output_schema": "schemas/answer.schema.json",
             "timeout_seconds": 10, "depends_on": ["ask"], "writes": {}},
        ],
        "fixture": "fixtures/workflow.json",
        "exports": [
            {"path": "answer.md", "format": "text",
             "value": {"from": "result", "path": "/answer"}},
            {"path": "source.json", "format": "json",
             "value": {"object": {
                 "chapter": {"from": "result", "path": "/chapter"},
                 "facts_sha256": {"from": "result", "path": "/facts_sha256"}}}},
        ],
        "extensions": {},
    }
    answer = fixture_answer or (
        "Fixture placeholder: build with --fixture-answer to record a real one.")
    fixture = {
        "profile": "workflow.fixture.v0",
        "input": {"question": fixture_question},
        "models": {},
        "tools": {TOOL_ID: [{
            "input": {"question": fixture_question},
            "output": {"answer": answer,
                       "chapter": {"name": name, "did": chapter_did,
                                   "url": facts["chapter_url"]},
                       "facts_sha256": facts_sha256}}]},
    }
    readme = f"""# {name}: agent package

Generated by `scripts/nanda/chapter_package.py`. Do not edit by hand.

Asks {name}'s agent one question and returns its answer. The agent runs on a
nandatown-oss runtime at `{host}` and answers from the chapter's own signed join
document, fetched from `{join.get('public_url')}` and verified before use.

| | |
|---|---|
| Tool | `{TOOL_ID}`: `POST {endpoint}` |
| Chapter did | `{chapter_did}` (pinned in the answer schema) |
| Facts sha256 | `{facts_sha256}` (pinned in the answer schema) |
| Model | none declared: the chapter agent uses its runtime's model |

What a verified run shows: the answer came back through the declared endpoint,
named this chapter and these facts. What it does not show: that the answer is
true, or that the chapter signed this package. The publisher key is the
package's own, pinned by the person; it is not the chapter's key.
"""
    files: dict[str, object] = {
        "MANIFEST.agent": manifest,
        "graph.json": graph,
        "policy/policy.json": policy,
        f"tools/{TOOL_ID}.tool.json": tool,
        "fixtures/workflow.json": fixture,
        "README.md": readme,
    }
    for sid, body in schemas(chapter_did, facts_sha256).items():
        files[f"schemas/{sid}.schema.json"] = body
    return files


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--snapshot", required=True)
    ap.add_argument("--origin", required=True)
    ap.add_argument("--agent-path", required=True)
    ap.add_argument("--version", default="0.1.0")
    ap.add_argument("--fixture-question",
                    default="How does an agent join this chapter?")
    ap.add_argument("--fixture-answer")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    out = Path(args.out)
    if out.exists() and any(out.iterdir()):
        print(f"refused: {out} is not empty", file=sys.stderr)
        return 2
    snapshot = json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
    files = build(snapshot, args.origin, args.agent_path, args.version,
                  args.fixture_question, args.fixture_answer)
    for rel, body in files.items():
        path = out / rel
        if isinstance(body, str):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
        else:
            dump(path, body)
    print(f"wrote {len(files)} files to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
