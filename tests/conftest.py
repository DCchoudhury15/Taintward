"""Shared test setup.

A fixed FPE key, so tokens are the same on every run. Without it the
redactor makes a random key per process, and a few tests that depend on
the token's shape could fail for rare keys. Tests that check key handling
patch the environment themselves.

``protect_litellm()`` patches LiteLLM's own modules, so what a test has
patched there is put back. And calls outside a run leave their taint for the
next call, so it is cleared after each test.
"""

import inspect
import os
import sys

import pytest

os.environ.setdefault("TAINTWARD_FPE_KEY", "EF4359D8D580AA4F7F036D6F04FB771B")


@pytest.fixture(autouse=True)
def _litellm_as_before():
    yield
    main = sys.modules.get("litellm.main")
    if main is None or not hasattr(main.completion, "__taintward_patched__"):
        return
    for name, module in list(sys.modules.items()):
        for attr, fn in list(vars(module).items()) if name.split(".")[0] == "litellm" else ():
            if inspect.isfunction(fn) and hasattr(fn, "__taintward_patched__"):
                setattr(module, attr, fn.__wrapped__)


@pytest.fixture(autouse=True)
def _no_taint_left():
    yield
    instr = sys.modules.get("taintward.sdk.instrumentation")
    if instr is not None:
        while instr._RUNS.get():
            instr.end_run()
        instr.end_run()  # the taint of calls outside a run
