"""Run the reference client offline, with an invented OAuth client, and record what it sends.

The reference is a Python library. This module replaces the vendor's OAuth credential in its
source **before** any of it runs, and stands in for the clock, for waiting and for the network.
Nothing here opens a socket.

The reference needs ``httpx`` and ``tenacity``. ``dacite`` and ``pycryptodome`` are used when
they are installed. Without them, small stand-ins do the same work: the parity job in CI runs
with the real ones, and the vectors must come out the same.
"""

from __future__ import annotations

import ast
import asyncio
import base64
import dataclasses
import importlib
import importlib.abc
import importlib.machinery
import importlib.util
import json
import socket
import sys
import time
import types
import typing
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

sys.dont_write_bytecode = True

PACKAGE = "saic_ismart_client_ng"

# ------------------------------------------------------------------ invented values ----

NOW_MS = 1_798_099_509_123  # 2026-12-24 08:05:09 GMT
CLIENT_ID = "test_client"
CLIENT_SECRET = "test_secret"
VIN = "TESTVN00000012345"
EMAIL = "synthetic.user+car@example.com"
PHONE = "5550001234"
COUNTRY_CODE = "49"
PASSWORD = "synthetic pässword, longer than the sixteen characters some apps cut at"
TOKEN = "synthetic-user-token-0001"


# ------------------------------------------------------------------- the credential ----


def _basic_constants(tree: ast.AST) -> list[ast.Constant]:
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and node.value.startswith("Basic ")
    ]


def _credential_file(checkout: Path) -> Path:
    return checkout / "src" / PACKAGE / "api" / "base.py"


def real_secrets(checkout: Path) -> dict[str, bytes]:
    """The vendor's OAuth credential, read from the syntax tree of the reference's source.

    It is only ever compared with this repository's files. See ``scan`` in generate.py. The
    client id alone is not in the result, because it may be an ordinary word.
    """
    found = _basic_constants(ast.parse(_credential_file(checkout).read_bytes()))
    if len(found) != 1:
        raise SystemExit("could not find the vendor credential to scan for; update real_secrets")
    encoded = found[0].value.removeprefix("Basic ")
    pair = base64.b64decode(encoded, validate=True)
    _client_id, _, secret = pair.partition(b":")
    if len(secret) < 6:
        raise SystemExit("the vendor credential has no secret worth scanning for")
    return {
        "the Basic credential": encoded.encode(),
        "the client id and secret": pair,
        "the client secret": secret,
    }


class _ReferenceLoader(importlib.machinery.SourceFileLoader):
    def source_to_code(self, data: Any, path: Any, *, _optimize: int = -1) -> Any:
        tree = ast.parse(data, path)
        constants = _basic_constants(tree)
        if self.name == f"{PACKAGE}.api.base" and len(constants) != 1:
            raise SystemExit("the reference holds its credential somewhere else now")
        for node in constants:
            pair = f"{CLIENT_ID}:{CLIENT_SECRET}".encode()
            node.value = "Basic " + base64.b64encode(pair).decode()
        return compile(tree, path, "exec", optimize=_optimize)

    def get_code(self, fullname: str) -> Any:
        # Straight from the source, so that no cached bytecode with the real one is used.
        path = self.get_filename(fullname)
        return self.source_to_code(self.get_data(path), path)


class _ReferenceFinder(importlib.abc.MetaPathFinder):
    def __init__(self, source: Path) -> None:
        self.source = source

    def find_spec(self, name: str, path: Any = None, target: Any = None) -> Any:
        if name != PACKAGE and not name.startswith(f"{PACKAGE}."):
            return None
        base = self.source.joinpath(*name.split("."))
        file = base / "__init__.py"
        folder = [str(base)] if file.exists() else None
        if folder is None:
            file = base.with_suffix(".py")
        if not file.exists():
            return None
        return importlib.util.spec_from_file_location(
            name,
            file,
            loader=_ReferenceLoader(name, str(file)),
            submodule_search_locations=folder,
        )


# ------------------------------------------------- stand-ins for missing packages ------


def _install(name: str, **members: Any) -> None:
    module = types.ModuleType(name)
    module.__path__ = []  # type: ignore[attr-defined]
    for key, value in members.items():
        setattr(module, key, value)
    sys.modules[name] = module
    parent, _, leaf = name.rpartition(".")
    if parent:
        setattr(sys.modules[parent], leaf, module)


def _stand_in_for_pycryptodome() -> None:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    class Mode:
        def __init__(self, key: bytes, iv: bytes) -> None:
            self.cipher = Cipher(algorithms.AES(key), modes.CBC(iv))

        def encrypt(self, data: bytes) -> bytes:
            step = self.cipher.encryptor()
            return step.update(data) + step.finalize()

        def decrypt(self, data: bytes) -> bytes:
            step = self.cipher.decryptor()
            return step.update(data) + step.finalize()

    def pad(data: bytes, size: int) -> bytes:
        count = size - len(data) % size
        return data + bytes([count]) * count

    def unpad(data: bytes, size: int) -> bytes:
        count = data[-1] if data else 0
        if len(data) % size or not 1 <= count <= size or data[-count:] != bytes([count]) * count:
            raise ValueError("Padding is incorrect.")
        return data[:-count]

    aes = types.SimpleNamespace(
        MODE_CBC=2, block_size=16, new=lambda key, _mode, iv: Mode(key, iv)
    )
    _install("Crypto")
    _install("Crypto.Cipher", AES=aes)
    _install("Crypto.Util")
    _install("Crypto.Util.Padding", pad=pad, unpad=unpad)


def _stand_in_for_dacite() -> None:
    class DaciteError(Exception):
        pass

    def build(kind: Any, value: Any) -> Any:
        if kind is Any:
            return value
        origin = typing.get_origin(kind)
        if origin in (typing.Union, types.UnionType):
            for option in typing.get_args(kind):
                try:
                    return build(option, value)
                except DaciteError:
                    continue
            raise DaciteError("no option fits")
        if origin is list:
            if not isinstance(value, list):
                raise DaciteError("not a list")
            return [build(typing.get_args(kind)[0], item) for item in value]
        if dataclasses.is_dataclass(kind):
            if not isinstance(value, dict):
                raise DaciteError("not an object")
            return from_dict(kind, value)
        if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
            raise DaciteError("wrong type")
        return value

    def from_dict(data_class: Any, data: Any) -> Any:
        if not isinstance(data, dict):
            raise DaciteError("not an object")
        # The schemas import some of their types inside the class body.
        names = {**vars(sys.modules[data_class.__module__])}
        for cls in (data_class, *_nested(data_class)):
            names.update({k: v for k, v in vars(cls).items() if isinstance(v, type)})
        hints = typing.get_type_hints(data_class, names, names)
        fields = {
            field.name: build(hints[field.name], data[field.name])
            for field in dataclasses.fields(data_class)
            if field.name in data
        }
        return data_class(**fields)

    def _nested(cls: Any) -> list[Any]:
        return [v for v in vars(cls).values() if isinstance(v, type)]

    _install("dacite", from_dict=from_dict, DaciteError=DaciteError)


def _missing(name: str) -> bool:
    return importlib.util.find_spec(name) is None


# --------------------------------------------------------- clock, waiting, network ------


class Clock:
    """The time of day and the monotonic clock, moved only by waiting."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.waited: list[float] = []

    @property
    def now_ms(self) -> int:
        return NOW_MS + int(sum(self.waited) * 1000)

    def monotonic(self) -> float:
        return 1000.0 + sum(self.waited)

    async def sleep(self, seconds: float, *_args: Any) -> None:
        self.waited.append(seconds)

    def __getattr__(self, name: str) -> Any:
        return getattr(time, name)


def _refuse(*_args: Any, **_kwargs: Any) -> Any:
    raise RuntimeError("the parity generator tried to reach the network")


Answer = Callable[[Any], Any]


class Harness:
    """The reference with every outside influence held still."""

    def __init__(self, checkout: Path) -> None:
        self.clock = clock = Clock()
        # The loop needs a socket pair of its own, so it is made before sockets are refused.
        self._loop = asyncio.new_event_loop()
        socket.create_connection = _refuse  # type: ignore[assignment]
        socket.socket.connect = _refuse  # type: ignore[assignment,method-assign]
        socket.getaddrinfo = _refuse  # type: ignore[assignment]
        # `tenacity` takes this function when it is imported.
        asyncio.sleep = clock.sleep  # type: ignore[assignment]

        import tenacity

        tenacity.time = clock  # type: ignore[attr-defined]
        if _missing("Crypto"):
            _stand_in_for_pycryptodome()
        if _missing("dacite"):
            _stand_in_for_dacite()
        sys.meta_path.insert(0, _ReferenceFinder(checkout / "src"))

        class FixedDatetime(datetime):
            @classmethod
            def now(cls, tz: Any = None) -> datetime:
                return datetime.fromtimestamp(clock.now_ms / 1000, tz)

        self.module("api.base").datetime = types.SimpleNamespace(
            datetime=FixedDatetime, timedelta=__import__("datetime").timedelta
        )
        self.module("net.client").datetime = FixedDatetime
        self.sent: list[dict[str, Any]] = []
        self.answer: Answer = lambda request: self.reply(request, {"code": 0, "data": {}})

    def module(self, name: str) -> Any:
        return importlib.import_module(f"{PACKAGE}.{name}" if name else PACKAGE)

    def run(self, coroutine: Any) -> Any:
        return self._loop.run_until_complete(coroutine)

    def configuration(self, region: str = "eu", **kwargs: Any) -> Any:
        make = self.module("model").SaicApiConfiguration
        name = "maxus_eu" if region == "maxus_eu" else f"mg_{region}"
        return getattr(make, name)(kwargs.pop("username", EMAIL), PASSWORD, **kwargs)

    def client(self, region: str = "eu", token: str = TOKEN, **kwargs: Any) -> Any:
        """A client of the reference whose requests end here."""
        import httpx

        made = self.module("").SaicApi(self.configuration(region, **kwargs))
        inner = made._AbstractSaicApi__api_client
        inner.user_token = token
        inner._SaicApiClient__client._transport = httpx.MockTransport(self._handle)
        return made

    def _handle(self, request: Any) -> Any:
        self.sent.append(
            {
                "method": request.method,
                "url": str(request.url),
                "headers": [[k.decode(), v.decode()] for k, v in request.headers.raw],
                "body": request.content.decode(),
            }
        )
        return self.answer(request)

    def take(self) -> list[dict[str, Any]]:
        sent, self.sent = self.sent, []
        return sent

    def reply(
        self,
        request: Any,
        body: Any,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
        encrypted: bool = True,
    ) -> Any:
        """An answer as the gateway would give it, made with the reference's own code."""
        import httpx

        text = body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))
        given = httpx.Headers({"Content-Type": "application/json", **(headers or {})})
        content: Any = text
        if encrypted:
            content, given = self.module("net.crypto").encrypt_response(
                original_request_url=str(request.url),
                original_response_headers=given,
                original_response_content=text,
                response_timestamp_ms=self.clock.now_ms + 77,
                base_uri=str(request.url).split("/v1/")[0] + "/v1/",
                tenant_id=request.headers["tenant-id"],
                user_token=request.headers.get("blade-auth", ""),
            )
        return httpx.Response(status, headers=given, content=content)

    def record(self, call: Callable[[], Any]) -> dict[str, Any]:
        """The one request a call makes."""
        self.clock.reset()
        self.take()
        self.run(call())
        (request,) = self.take()
        return request
