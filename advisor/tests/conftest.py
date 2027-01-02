"""Offline guard (D21, phase 10 review): no test may start a real `claude`.

An autouse fixture replaces subprocess.run, the runner Claude.call uses by default, with a function
that fails the test. use_fake_claude() (fakes.py) replaces it again inside a test, so the fake wins.
The one test that runs a fake executable through a real subprocess opts out with `real_subprocess`.
"""

import subprocess

import pytest

import advisor.llm as llm

REAL_RUN = subprocess.run  # captured before any test can patch it


def _refuse(*args, **kwargs):
    pytest.fail("real claude call attempted in tests")


@pytest.fixture(autouse=True)
def no_real_claude(monkeypatch):
    monkeypatch.setattr(llm.subprocess, "run", _refuse)


@pytest.fixture
def real_subprocess(monkeypatch):
    """Opt out of the guard for the test that needs a real subprocess (a fake `claude` executable on PATH)."""
    monkeypatch.setattr(llm.subprocess, "run", REAL_RUN)
