"""Pytest fixtures: isolated API environments and database helpers."""

from __future__ import annotations

import itertools
import logging
import shutil
import sys
import tempfile
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpx2").setLevel(logging.WARNING)

from fastapi.testclient import TestClient  # noqa: E402

from gateway.config import Settings  # noqa: E402
from gateway.main import create_app  # noqa: E402
from gateway.seed import seed_demo  # noqa: E402
from tests.helpers import op_headers  # noqa: E402


@dataclass
class ApiEnv:
    app: Any
    client: TestClient
    tokens: dict[str, str]
    settings: Settings
    directory: Path
    session_factory: Any
    active_policy_version: int = 1


@pytest.fixture
def policy_yaml() -> str:
    return (ROOT / "policies" / "demo.yaml").read_text(encoding="utf-8")


@pytest.fixture
def workdir():
    """Writable temp directory that does not depend on pytest's tmp_path ACLs."""
    path = Path(tempfile.mkdtemp(prefix="agent-firewall-test-"))
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def api_factory(workdir: Path):
    stack = ExitStack()
    counter = itertools.count()

    def make_env(
        *,
        policy_yaml: str | None = None,
        judge_model: str | None = None,
        tool_timeout_seconds: float = 10.0,
        auto_seed: bool = False,
    ) -> ApiEnv:
        directory = workdir / f"env_{next(counter)}"
        directory.mkdir(parents=True, exist_ok=True)
        settings = Settings(
            _env_file=None,
            environment="test",
            database_url=f"sqlite:///{directory / 'app.db'}",
            checkpoint_backend="sqlite",
            checkpoint_sqlite_path=str(directory / "checkpoints.sqlite"),
            auto_seed=auto_seed,
            judge_model=judge_model,
            tool_timeout_seconds=tool_timeout_seconds,
        )
        app = create_app(settings)
        client = stack.enter_context(TestClient(app))
        if auto_seed:
            tokens = app.state.demo_tokens
            assert tokens
        else:
            tokens = seed_demo(app.state.session_factory)
        env = ApiEnv(
            app=app,
            client=client,
            tokens=tokens,
            settings=settings,
            directory=directory,
            session_factory=app.state.session_factory,
        )
        if policy_yaml is not None:
            response = client.post(
                "/v1/policies",
                headers=op_headers(tokens, "operator_security"),
                json={"yaml": policy_yaml},
            )
            assert response.status_code == 201, response.text
            env.active_policy_version = response.json()["version"]
        return env

    yield make_env
    stack.close()


@pytest.fixture
def api(api_factory: Callable[..., ApiEnv]) -> ApiEnv:
    return api_factory()
