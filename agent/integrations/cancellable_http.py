from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any

import httpx


class CancellableHTTPCancelled(RuntimeError):
    """An integration HTTP call was interrupted by an execution cancellation."""


@dataclass(frozen=True)
class CancellableHTTPResponse:
    status_code: int
    content: bytes


def _is_cancelled(cancellation: Any | None) -> bool:
    return cancellation is not None and bool(getattr(cancellation, "cancelled", False))


def _cancellation_reason(cancellation: Any | None) -> str:
    return str(getattr(cancellation, "reason", "") or "execution_cancelled")


def cancellable_http_request(
    *,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    content: bytes | None = None,
    timeout_seconds: float,
    cancellation: Any | None = None,
) -> CancellableHTTPResponse:
    """Run a sync integration HTTP call that can be closed while in flight.

    ``urlopen`` has a timeout but no cancellation token.  Integration clients
    use this helper so an operator cancellation closes the underlying httpx
    connection instead of leaving a Burp or Metasploit REST call running until
    its normal timeout.
    """

    if _is_cancelled(cancellation):
        raise CancellableHTTPCancelled(_cancellation_reason(cancellation))

    client = httpx.Client(timeout=timeout_seconds)
    if cancellation is None:
        try:
            response = client.request(method, url, headers=headers, content=content)
            return CancellableHTTPResponse(
                status_code=response.status_code,
                content=response.content,
            )
        finally:
            client.close()

    outcome: dict[str, Any] = {}

    def _close_client() -> None:
        try:
            client.close()
        except BaseException:
            pass

    def _request() -> None:
        try:
            response = client.request(method, url, headers=headers, content=content)
            outcome["response"] = CancellableHTTPResponse(
                status_code=response.status_code,
                content=response.content,
            )
        except BaseException as exc:  # noqa: BLE001 - returned to the caller below.
            outcome["error"] = exc
        finally:
            _close_client()

    worker = threading.Thread(target=_request, name="integration-http", daemon=True)
    worker.start()
    while worker.is_alive():
        worker.join(0.05)
        if _is_cancelled(cancellation):
            # Closing from the request thread can itself block on the transport
            # lock under load. Cancellation latency is part of the contract, so
            # wake the transport in a helper and return now.
            threading.Thread(
                target=_close_client,
                name="integration-http-cancel",
                daemon=True,
            ).start()
            raise CancellableHTTPCancelled(_cancellation_reason(cancellation))
    worker.join()

    if "error" in outcome:
        raise outcome["error"]
    return outcome["response"]
