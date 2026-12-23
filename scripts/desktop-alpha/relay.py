"""Short-lived operator bridge for the isolated Windows 11 VM acceptance rig.

Run one end on the VM host and one end on the restricted test worker.
Both need their own one-use TLS identity and the opposite public certificate.
Only the browser broker's local adapter can open a console. No listening VNC
port, remote shell, or persistent guest configuration.
"""
import asyncio
import contextlib
import os
import pathlib
import secrets
import ssl
import subprocess
import sys

VM = "104"
PORT = 19446


async def pump(reader, writer):
    while chunk := await reader.read(65536):
        writer.write(chunk)
        await writer.drain()


async def bridge(reader, writer, peer, output):
    tasks = [asyncio.create_task(pump(reader, output)), asyncio.create_task(pump(peer, writer))]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        writer.close()
        output.close()


async def operator(host):
    # A new, expiring Proxmox console ticket per authorized attach. Neither
    # the Windows password nor the Proxmox ticket is passed on a command line.
    config = subprocess.check_output(["sudo", "-n", "qm", "config", VM], text=True)
    if "name: flyw8t-terminal-lab" not in config.splitlines():
        raise RuntimeError("Unexpected VM")
    tls = ssl.create_default_context(cafile="worker.crt")
    tls.load_cert_chain("lab.crt", "lab.key")
    while True:
        reader, writer = await asyncio.open_connection(host, PORT, ssl=tls, server_hostname="flyw8t-worker")
        try:
            if await reader.readexactly(1) != b"A":
                return
            ticket = secrets.token_urlsafe(12)
            command = ["sudo", "-n", "--preserve-env=LC_PVE_TICKET", "qm", "vncproxy", VM]
            child = await asyncio.create_subprocess_exec(
                *command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                env={**os.environ, "LC_PVE_TICKET": ticket})
            try:
                writer.write(ticket[:8].encode("ascii"))
                await writer.drain()
                await bridge(reader, writer, child.stdout, child.stdin)
            finally:
                child.stdin.close()
                try:
                    await asyncio.wait_for(child.wait(), 2)
                except TimeoutError:
                    child.terminate()
                    await child.wait()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()


async def worker(host, allowed):
    tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    tls.load_cert_chain("private/worker.crt", "private/worker.key")
    tls.load_verify_locations("private/lab.crt")
    tls.verify_mode = ssl.CERT_REQUIRED
    waiting = asyncio.Queue(maxsize=1)

    async def accept(reader, writer):
        if writer.get_extra_info("peername")[0] != allowed or waiting.full():
            writer.close()
        else:
            waiting.put_nowait((reader, writer))

    async def attach(reader, writer):
        try:
            upstream, channel = await asyncio.wait_for(waiting.get(), 5)
            channel.write(b"A")
            await channel.drain()
            await bridge(reader, writer, upstream, channel)
        except (TimeoutError, ConnectionError):
            pass
        finally:
            writer.close()

    path = pathlib.Path("pilot/console.sock")
    if path.parent.stat().st_mode & 0o077:
        raise PermissionError("private pilot directory required")
    if path.is_socket():
        path.unlink()
    async with await asyncio.start_server(accept, host, PORT, ssl=tls, ssl_handshake_timeout=5) as public:
        async with await asyncio.start_unix_server(attach, str(path)) as local:
            print("Private console relay ready", flush=True)
            await asyncio.gather(public.serve_forever(), local.serve_forever())


async def main():
    os.umask(0o077)
    async with asyncio.timeout(1200):
        if sys.argv[1] == "operator":
            await operator(sys.argv[2])
        elif sys.argv[1] == "worker":
            await worker(sys.argv[2], sys.argv[3])
        else:
            raise ValueError("expected operator or worker")


if __name__ == "__main__":
    with contextlib.suppress(TimeoutError):
        asyncio.run(main())
