import shutil

import pytest
from vectors import CONTRACT, contract_problems


def test_vendored_contract_matches_its_checksums():
    assert contract_problems(CONTRACT) == []


@pytest.fixture
def copy(tmp_path):
    return shutil.copytree(CONTRACT, tmp_path / "contract")


def test_a_changed_file_is_found(copy):
    file = copy / "auth/README.md"
    file.write_bytes(file.read_bytes() + b" ")
    assert contract_problems(copy) == ["changed: auth/README.md"]


def test_an_extra_file_is_found(copy):
    (copy / "auth/pkce/testcases/more.json").write_text("[]")
    assert contract_problems(copy) == ["extra: auth/pkce/testcases/more.json"]


def test_a_missing_file_is_found(copy):
    (copy / "auth/README.md").rename(copy / "README.md")
    assert contract_problems(copy) == ["missing: auth/README.md"]
