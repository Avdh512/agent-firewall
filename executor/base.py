"""Thread-isolated tool executor with timeout handling and no credential exposure."""

from __future__ import annotations

import copy
import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from dataclasses import dataclass
from time import monotonic
from typing import Any, Literal

logger = logging.getLogger(__name__)

ToolHandler = Callable[[dict[str, Any], str], dict[str, Any]]


@dataclass
class ExecutionOutcome:
    status: Literal["succeeded", "failed", "unknown"]
    output: dict[str, Any] | None = None
    error: str | None = None
    duration_ms: int = 0
    tool: str = ""


class ToolExecutor:
    """Runs registered tool handlers in an isolated worker pool.

    - Handlers receive a deep copy of arguments; callers cannot mutate them.
    - A timeout marks the outcome ``unknown`` rather than failed, because the
      side effect may already have happened. Reconciliation decides what to do.
    - Handler exceptions become ``failed`` with a bounded error message.
    - Tool credentials belong here (in real connectors), never in agent state.
    """

    def __init__(
        self,
        handlers: dict[str, ToolHandler] | None = None,
        *,
        default_timeout_seconds: float = 10.0,
        max_workers: int = 8,
        name: str = "executor",
    ) -> None:
        self._handlers: dict[str, ToolHandler] = dict(handlers or {})
        self._default_timeout = default_timeout_seconds
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix=name)
        self.name = name

    def register(self, tool: str, handler: ToolHandler) -> None:
        self._handlers[tool] = handler

    def registered_tools(self) -> list[str]:
        return sorted(self._handlers)

    def execute(
        self,
        *,
        tool: str,
        args: dict[str, Any],
        idempotency_key: str,
        call_id: str,
        timeout_seconds: float | None = None,
    ) -> ExecutionOutcome:
        started = monotonic()

        def elapsed_ms() -> int:
            return int((monotonic() - started) * 1000)

        handler = self._handlers.get(tool)
        if handler is None:
            logger.error("Tool %s is not registered in the executor", tool)
            return ExecutionOutcome(
                status="failed",
                error=f"Tool '{tool}' is not registered with the executor",
                duration_ms=elapsed_ms(),
                tool=tool,
            )

        limit = self._default_timeout if timeout_seconds is None else timeout_seconds
        try:
            future = self._pool.submit(handler, copy.deepcopy(args), idempotency_key)
        except RuntimeError as exc:
            return ExecutionOutcome(
                status="failed",
                error=f"Executor unavailable: {type(exc).__name__}",
                duration_ms=elapsed_ms(),
                tool=tool,
            )

        try:
            output = future.result(timeout=limit)
        except FuturesTimeoutError:
            future.cancel()
            logger.error(
                "Tool %s timed out after %.2fs for call %s; outcome unknown",
                tool,
                limit,
                call_id,
            )
            return ExecutionOutcome(
                status="unknown",
                error=(
                    f"Tool timed out after {limit:g}s; outcome is unknown and must be reconciled "
                    "before retrying"
                ),
                duration_ms=elapsed_ms(),
                tool=tool,
            )
        except Exception as exc:
            logger.error("Tool %s failed for call %s: %s", tool, call_id, type(exc).__name__)
            message = str(exc).strip().replace("\n", " ")[:300]
            return ExecutionOutcome(
                status="failed",
                error=f"{type(exc).__name__}: {message}" if message else type(exc).__name__,
                duration_ms=elapsed_ms(),
                tool=tool,
            )

        if not isinstance(output, dict):
            return ExecutionOutcome(
                status="failed",
                error="Tool handler returned a non-object result",
                duration_ms=elapsed_ms(),
                tool=tool,
            )
        return ExecutionOutcome(
            status="succeeded",
            output=output,
            duration_ms=elapsed_ms(),
            tool=tool,
        )

    def close(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)
