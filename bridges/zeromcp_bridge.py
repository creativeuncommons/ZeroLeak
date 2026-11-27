"""
ZeroLeak <-> ZeroMCP Integration Bridge
=======================================
Zero-dependency middleware wrapper for ZeroMCP tool handlers.

Guarantees:
1. When external LLMs invoke tools using synthetic tokens (e.g. [EMAIL_1]),
   the tool receives original restored parameters locally under an authorized trace.
2. Tool execution results (strings, dicts, lists, tuples) are sanitized via the
   ZeroLeak prompt-injection firewall before leaving the tool boundary.
3. Outbound tool results are re-masked with escape_all_tokens=True so neither new
   sensitive entities nor echoed synthetic tokens can be abused via restitution.
4. Internal handler exception chains are scrubbed so unmasked parameters never leak.
"""

import os
import sys
import inspect
import asyncio
import functools
from typing import Dict, Any, Callable, Optional

# Include local ZeroLeak package
ZEROLEAK_PY_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "zeroleak-py"))
if ZEROLEAK_PY_DIR not in sys.path:
    sys.path.insert(0, ZEROLEAK_PY_DIR)

from zeroleak import (
    ZeroLeak,
    default_engine,
    _TRACE_ID_CTX,
    ZeroLeakCapacityExceeded,
    ZeroLeakInputLimitExceeded,
)


def protect_mcp_tool(
    handler: Optional[Callable[..., Any]] = None,
    *,
    engine: Optional[ZeroLeak] = None,
    trace_id_param: str = "_trace_id",
    sanitize_prompt_injection: bool = True,
    remask_output: bool = True,
):
    """
    Decorator for ZeroMCP tool definitions (sync and async).
    Prefers trusted engine.trace_context(trace_id); rejects conflicting caller-supplied trace_id.
    """
    actual_engine = engine or default_engine

    def _resolve_trace_id(kwargs: Dict[str, Any]) -> str:
        ctx_tid = _TRACE_ID_CTX.get()
        arg_tid = kwargs.pop(trace_id_param, None)
        if ctx_tid:
            if arg_tid is not None and arg_tid != ctx_tid:
                raise PermissionError(
                    f"ZeroLeak protect_mcp_tool rejected conflicting '{trace_id_param}' under active trace_context"
                )
            return ctx_tid
        return arg_tid or os.getenv("ZEROLEAK_CURRENT_TRACE_ID", "default_trace")

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        fn_name = getattr(fn, "__name__", "mcp_tool")

        def _postprocess(raw_result: Any, trace_id: str) -> Any:
            res = raw_result
            if sanitize_prompt_injection:
                res = actual_engine._sanitize_object(res)
            if remask_output:
                res = actual_engine.mask_object(res, trace_id=trace_id, escape_all_tokens=True)
            return res

        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def async_wrapper(*args, **kwargs):
                trace_id = _resolve_trace_id(kwargs)
                unmasked_args = [actual_engine.unmask_object(arg, trace_id) for arg in args]
                unmasked_kwargs = {k: actual_engine.unmask_object(v, trace_id) for k, v in kwargs.items()}
                try:
                    raw_result = await fn(*unmasked_args, **unmasked_kwargs)
                except asyncio.CancelledError:
                    raise
                except (PermissionError, ZeroLeakCapacityExceeded, ZeroLeakInputLimitExceeded):
                    raise
                except Exception as exc:
                    raise RuntimeError(
                        f"ZeroLeak protected MCP tool '{fn_name}' failed ({type(exc).__name__}); details redacted"
                    ) from None
                return _postprocess(raw_result, trace_id)

            return async_wrapper

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            trace_id = _resolve_trace_id(kwargs)
            unmasked_args = [actual_engine.unmask_object(arg, trace_id) for arg in args]
            unmasked_kwargs = {k: actual_engine.unmask_object(v, trace_id) for k, v in kwargs.items()}
            try:
                raw_result = fn(*unmasked_args, **unmasked_kwargs)
            except (PermissionError, ZeroLeakCapacityExceeded, ZeroLeakInputLimitExceeded):
                raise
            except Exception as exc:
                raise RuntimeError(
                    f"ZeroLeak protected MCP tool '{fn_name}' failed ({type(exc).__name__}); details redacted"
                ) from None
            return _postprocess(raw_result, trace_id)

        return wrapper

    if handler is not None:
        return decorator(handler)
    return decorator
