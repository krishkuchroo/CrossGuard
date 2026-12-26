"""The one way out of a closed container: TLS connections to one host by its name, and no others.

It is started as ``python -I relay.py`` in a container of its own that is on two networks. The agent
finds it under the name of the host of its model. The first record of a connection says in the clear
which site is wanted. Only the exact name of that host is passed on, always to that host. The
connection stays encrypted from end to end, so what is asked for inside it is not seen here.
"""

from __future__ import annotations

import asyncio
import contextlib

HOST = "api.anthropic.com"
PORT = 443

# One record of TLS can have this many bytes. A greeting in more than one is refused.
_MOST_BYTES = 2**14
_GREETING_SECONDS = 10.0
_HANDSHAKE = 22
_CLIENT_HELLO = 1
_SERVER_NAME = 0
_ENCRYPTED_HELLO = 0xFE0D


class _Fields:
    """Reads fields from the start of some bytes. Too few of them is an error."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    def __bool__(self) -> bool:
        return bool(self._data)

    def take(self, count: int) -> bytes:
        if len(self._data) < count:
            raise ValueError("cut off")
        found, self._data = self._data[:count], self._data[count:]
        return found

    def number(self, size: int) -> int:
        return int.from_bytes(self.take(size))

    def block(self, size: int) -> bytes:
        """What follows its own length, which has ``size`` bytes."""
        return self.take(self.number(size))


def _whole(data: bytes, size: int) -> _Fields:
    """The one block that fills the data."""
    outer = _Fields(data)
    inner = _Fields(outer.block(size))
    if outer:
        raise ValueError("more than was announced")
    return inner


def server_name(handshake: bytes) -> bytes | None:
    """The name in a greeting of TLS. None when there is none, or when it is not the only one."""
    try:
        message = _Fields(handshake)
        if message.number(1) != _CLIENT_HELLO:
            return None
        hello = _Fields(message.block(3))
        if message:
            return None
        hello.take(2 + 32)
        for size in (1, 2, 1):
            # The session, the ciphers and the compressions.
            hello.block(size)
        extensions = _Fields(hello.block(2))
        if hello:
            return None
        found: dict[int, bytes] = {}
        while extensions:
            kind, content = extensions.number(2), extensions.block(2)
            if kind in found:
                return None
            found[kind] = content
        # It can hide another name behind the one in the clear.
        if _ENCRYPTED_HELLO in found or _SERVER_NAME not in found:
            return None
        names = _whole(found[_SERVER_NAME], 2)
        if names.number(1) != 0:
            return None
        name = names.block(2)
        return None if names else name
    except ValueError:
        return None


async def _greeting(reader: asyncio.StreamReader) -> bytes | None:
    """The first record, when it asks for the one host. It is read however it is cut."""
    try:
        async with asyncio.timeout(_GREETING_SECONDS):
            head = await reader.readexactly(5)
            length = int.from_bytes(head[3:])
            if head[0] != _HANDSHAKE or head[1] != 3 or not 0 < length <= _MOST_BYTES:
                return None
            body = await reader.readexactly(length)
    except (TimeoutError, asyncio.IncompleteReadError, OSError):
        return None
    return head + body if server_name(body) == HOST.encode() else None


async def _copy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    with contextlib.suppress(OSError):
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    with contextlib.suppress(OSError):
        writer.close()


async def serve(host: str = HOST, port: int = PORT, listen: int = PORT) -> asyncio.Server:
    async def pass_on(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        greeting = await _greeting(reader)
        if greeting is None:
            writer.close()
            return
        try:
            there, back = await asyncio.open_connection(host, port)
        except OSError:
            writer.close()
            return
        back.write(greeting)
        await asyncio.gather(_copy(reader, back), _copy(there, writer))

    return await asyncio.start_server(pass_on, "0.0.0.0", listen)


async def _main() -> None:
    server = await serve()
    print("ready", flush=True)
    await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(_main())
