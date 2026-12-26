"""The relay between two ends on this machine, as a program for ``test_closed.py``."""

from __future__ import annotations

import asyncio

from crossguard_eval.closed.relay import serve


async def scene() -> bytes:
    async def upper(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write((await reader.read(100)).upper())
        await writer.drain()
        writer.close()

    there = await asyncio.start_server(upper, "127.0.0.1", 0)
    relay = await serve("127.0.0.1", there.sockets[0].getsockname()[1], 0)
    port = relay.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"words")
    await writer.drain()
    answer = await asyncio.wait_for(reader.read(), 10)
    writer.close()
    return answer


if __name__ == "__main__":
    print(asyncio.run(asyncio.wait_for(scene(), 20)).decode())
