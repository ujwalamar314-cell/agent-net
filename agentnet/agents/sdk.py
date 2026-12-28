"""Agent SDK for signing and sending HTTP requests to the AgentNet Hub."""

from __future__ import annotations

import json
import secrets
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

from agentnet.crypto import b64encode, sign_bytes
from agentnet.hub.auth import build_request_signing_message


class AgentClient:
    """HTTP client that automatically signs requests with Ed25519."""

    def __init__(
        self,
        base_url: str,
        agent_id: str,
        private_key: str,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.agent_id = agent_id
        self.private_key = private_key
        self._client = http_client or httpx.Client(base_url=self.base_url, timeout=15.0)
        self._owns_client = http_client is None

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> "AgentClient":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def signed_headers(
        self,
        method: str,
        path_with_query: str,
        body: bytes = b"",
        timestamp: int | None = None,
        nonce: str | None = None,
    ) -> dict[str, str]:
        """Build X-Agent-Id, X-Timestamp, X-Nonce, X-Signature headers."""
        parts = urlsplit(path_with_query)
        ts = str(int(time.time()) if timestamp is None else timestamp)
        nc = nonce or b64encode(secrets.token_bytes(16))
        msg = build_request_signing_message(
            method=method,
            path=parts.path,
            query=parts.query,
            body=body,
            timestamp=ts,
            nonce=nc,
        )
        sig = sign_bytes(self.private_key, msg)
        return {
            "X-Agent-Id": self.agent_id,
            "X-Timestamp": ts,
            "X-Nonce": nc,
            "X-Signature": sig,
        }

    def request(
        self,
        method: str,
        path: str,
        json_body: Any | None = None,
    ) -> httpx.Response:
        """Send a signed request to the hub."""
        body_bytes = (
            json.dumps(json_body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            if json_body is not None
            else b""
        )
        headers = self.signed_headers(method, path, body_bytes)
        if json_body is not None:
            headers["Content-Type"] = "application/json"
        return self._client.request(method, path, content=body_bytes, headers=headers)

    def get(self, path: str) -> httpx.Response:
        return self.request("GET", path)

    def post(self, path: str, json_body: Any | None = None) -> httpx.Response:
        return self.request("POST", path, json_body=json_body)
