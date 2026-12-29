import pytest
from fake_issuer import FakeIssuer
from vectors import all_cases


def _is_whole_run(config):
    option = config.option
    chosen = option.keyword or option.markexpr or getattr(option, "lf", False)
    return not chosen and not option.deselect and config.args_source.name != "ARGS"


def pytest_collection_finish(session):
    if session.testsfailed or not _is_whole_run(session.config):
        return
    read = {tuple(m.args) for item in session.items for m in item.iter_markers("vector")}
    unread = all_cases() - read
    if unread:
        raise pytest.UsageError(f"vector cases that no test reads: {sorted(unread)}")


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item, call):
    report = yield
    if report.skipped and item.get_closest_marker("vector"):
        report.outcome = "failed"
        report.longrepr = "a contract vector must not be skipped"
    return report


@pytest.fixture
def issuer():
    with FakeIssuer() as running:
        yield running
