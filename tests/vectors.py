"""The vendored contract: its checksums and its vectors."""

import hashlib
import json
import re
from pathlib import Path

import pytest

CONTRACT = Path(__file__).parents[1] / "contract"


def load(name):
    return json.loads((CONTRACT / "auth" / name).read_text(encoding="utf-8"))


def cases_of(name):
    data = load(name)
    cases = data["cases"] if isinstance(data, dict) else data
    assert cases, f"{name} is empty"
    assert len({c["name"] for c in cases}) == len(cases), f"{name} has two cases with one name"
    return cases


def vector_params(name):
    """One parameter for each case. `conftest.py` checks that every case of every file ran."""
    return [
        pytest.param(case, id=case["name"], marks=pytest.mark.vector(name, case["name"]))
        for case in cases_of(name)
    ]


def all_cases():
    root = CONTRACT / "auth"
    files = [p.relative_to(root).as_posix() for p in root.glob("**/testcases/*.json")]
    assert files
    return {(file, case["name"]) for file in files for case in cases_of(file)}


def contract_problems(contract):
    listed = {}
    for line in (contract / "SHA256SUMS").read_text().splitlines():
        digest, _, name = line.partition("  ")
        listed[name] = digest
    found = {p.relative_to(contract).as_posix(): p for p in (contract / "auth").rglob("*") if p.is_file()}
    problems = [f"missing: {n}" for n in listed.keys() - found.keys()]
    problems += [f"extra: {n}" for n in found.keys() - listed.keys()]
    problems += [
        f"changed: {n}"
        for n in listed.keys() & found.keys()
        if hashlib.sha256(found[n].read_bytes()).hexdigest() != listed[n]
    ]
    if not listed:
        problems.append("SHA256SUMS is empty")
    if not re.fullmatch(r"[0-9a-f]{40}(-dirty)?\n", (contract / "HUB_COMMIT").read_text()):
        problems.append("HUB_COMMIT is not a commit")
    return sorted(problems)
