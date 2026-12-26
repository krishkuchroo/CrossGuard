"""The one way out of a closed container: bytes from port 443 to one fixed host, and to no other.

It is started as ``python -I relay.py`` in a container of its own that is on two networks. The agent
finds it under the name of the host of its model. The connection stays encrypted from end to end, so
nothing here can read it, and whoever connects cannot choose where it goes.
"""

from __future__ import annotations

import asyncio
import contextlib

HOST = "api.anthropic.com"
PORT = 443


async def _copy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    with contextlib.suppress(OSError):
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    with contextlib.suppress(OSError):
        writer.close()


async def serve(host: str = HOST, port: int = PORT, listen: int = PORT) -> asyncio.Server:
    async def pass_on(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            there, back = await asyncio.open_connection(host, port)
        except OSError:
            writer.close()
            return
        await asyncio.gather(_copy(reader, back), _copy(there, writer))

    return await asyncio.start_server(pass_on, "0.0.0.0", listen)


async def _main() -> None:
    server = await serve()
    print("ready", flush=True)
    await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(_main())
