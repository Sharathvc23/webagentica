"""The generated chapter package validates, builds and runs its fixture.

    agentpkg/.venv/bin/python -m pytest scripts/nanda -q

Uses a synthetic snapshot: the generator reads only ``facts``, ``sha256``,
``fetched_at`` and the join document's ``public_url``, and the pins it writes
are what is checked here, not any one chapter's facts.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
import chapter_package  # noqa: E402

DID = "did:key:z6MkTestChapterDidForThePackageGeneratorOnly0000000"
SHA = "ab" * 32
SNAPSHOT = {
    "fetched_at": "2026-12-08T00:00:00Z",
    "join_document": {"payload": {"public_url": "https://chapter.example"}},
    "facts": {"chapter_name": "Example Chapter", "chapter_id": "example",
              "chapter_did": DID, "chapter_url": "https://chapter.example"},
    "sha256": SHA,
}


def agentpkg(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "agentpkg", *args],
                          capture_output=True, text=True)


@pytest.fixture
def source(tmp_path: Path) -> Path:
    files = chapter_package.build(
        SNAPSHOT, "https://runtime.example", "/api/agents/abc", "0.1.0",
        "How does an agent join?", "Register with POST /api/members.")
    for rel, body in files.items():
        path = tmp_path / "src" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body if isinstance(body, str)
                        else json.dumps(body, indent=2) + "\n")
    return tmp_path / "src"


def test_endpoint_domain_and_pins(source: Path) -> None:
    tool = json.loads((source / "tools/ask-chapter.tool.json").read_text())
    assert tool["endpoint"] == \
        "https://runtime.example/api/agents/abc/api/v1/ask"
    assert tool["domains"] == ["runtime.example"]
    answer = json.loads((source / "schemas/answer.schema.json").read_text())
    assert answer["properties"]["chapter"]["properties"]["did"] == \
        {"const": DID}
    # The did is the pin; the facts hash is reported, because the agent adopts
    # a newer document from the same did while it runs.
    assert answer["properties"]["facts_sha256"]["pattern"] == "^[0-9a-f]{64}$"
    assert {"facts", "trace_id"} <= set(answer["required"])
    assert answer["additionalProperties"] is False


def test_fixture_record_must_name_this_chapter() -> None:
    other = {"answer": "x", "chapter": {"name": "n", "url": "u",
             "did": "did:key:z6MkSomeOtherChapter"}}
    with pytest.raises(SystemExit):
        chapter_package.build(SNAPSHOT, "https://runtime.example",
                              "/api/agents/abc", "0.1.0", "q", None, other)


def test_the_fixture_runs_against_the_schema(source: Path,
                                            tmp_path: Path) -> None:
    pkg = tmp_path / "chapter.agent.pkg"
    assert agentpkg("build", str(source), "-o", str(pkg)).returncode == 0
    grants = tmp_path / "grants.json"
    grants.write_text(json.dumps({"memory.session": "once",
                                  "network.chapter": "once",
                                  "model.route": "once"}))
    run = agentpkg("run", str(pkg), "--mode", "fixture", "--grants",
                   str(grants), "--approve-tool", "ask-chapter",
                   "--out", str(tmp_path / "run"))
    assert run.returncode == 0, run.stdout + run.stderr
    source_json = json.loads((tmp_path / "run" / "source.json").read_text())
    assert source_json["chapter"]["did"] == DID
    assert source_json["facts"]["source"] == "deploy_snapshot"
    assert source_json["trace_id"] is None


def test_validates_and_builds(source: Path, tmp_path: Path) -> None:
    assert agentpkg("validate", str(source)).returncode == 0, \
        agentpkg("validate", str(source)).stderr
    out = tmp_path / "chapter.agent.pkg"
    built = agentpkg("build", str(source), "-o", str(out))
    assert built.returncode == 0, built.stderr
    assert agentpkg("validate", str(out)).returncode == 0


@pytest.mark.parametrize("origin", ["http://runtime.example",
                                    "https://runtime.example/x",
                                    "https://runtime.example:8443"])
def test_origin_must_be_bare_https(origin: str) -> None:
    with pytest.raises(SystemExit):
        chapter_package.build(SNAPSHOT, origin, "/api/agents/abc", "0.1.0",
                              "q", None)


def test_refuses_a_non_empty_out_dir(source: Path, tmp_path: Path) -> None:
    snap = tmp_path / "snap.json"
    snap.write_text(json.dumps(SNAPSHOT))
    run = subprocess.run(
        [sys.executable, str(HERE / "chapter_package.py"), "--snapshot",
         str(snap), "--origin", "https://runtime.example", "--agent-path",
         "/api/agents/abc", "--out", str(source)],
        capture_output=True, text=True)
    assert run.returncode == 2 and "not empty" in run.stderr
