"""The relay between two ends on this machine, as a program for ``test_closed.py``.

It reads one JSON object: ``parts``, pieces of what a client sends in hex, and ``seconds``, how long
the relay waits for a greeting. It prints how many connections the host got and what came, in hex.
"""

from __future__ import annotations

import asyncio
import json
import sys

from crossguard_eval.closed import relay


async def scene(parts: list[bytes]) -> dict[str, object]:
    got = bytearray()
    connections = 0
    wanted = sum(map(len, parts))

    async def host(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal connections
        connections += 1
        while len(got) < wanted and (data := await reader.read(65536)):
            got.extend(data)
        writer.write(b"an answer")
        await writer.drain()
        writer.close()

    there = await asyncio.start_server(host, "127.0.0.1", 0)
    between = await relay.serve("127.0.0.1", there.sockets[0].getsockname()[1], 0)
    port = between.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    answer = b""
    try:
        for part in parts:
            writer.write(part)
            await writer.drain()
            await asyncio.sleep(0.02)
        answer = await reader.read()
    except ConnectionError:
        # Closed by the relay while something was still on its way.
        pass
    writer.close()
    return {"connections": connections, "got": got.hex(), "answer": answer.decode()}


if __name__ == "__main__":
    given = json.load(sys.stdin)
    relay._GREETING_SECONDS = given["seconds"]  # pyright: ignore[reportPrivateUsage]
    pieces = [bytes.fromhex(part) for part in given["parts"]]
    print(json.dumps(asyncio.run(asyncio.wait_for(scene(pieces), 30))))
