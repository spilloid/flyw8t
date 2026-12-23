"""Temporary console bridge for the enrolled Flywat alpha canary (VM 107).

Run from separate private certificate directories on the PVE host and in
the pod, each with lab.crt and worker.crt. The PVE directory also needs
lab.key (certificate DNS SAN flywat-operator); the pod needs worker.key.
Use fresh signed-for-this-run leaf identities with the appropriate TLS
server/client purposes. Restrict TCP 19446 to the designated worker IP.

    python3 /path/to/hosted_relay.py operator PVE_LAN_IP WORKER_NODE_IP
    python3 /path/to/hosted_relay.py worker PVE_LAN_IP

Start the operator first and wait for its readiness message. The pod makes
outbound connections only and creates /check/pilot/console.sock after an
authenticated heartbeat. Both processes expire 20 minutes after startup.
"""
import argparse
import asyncio
import contextlib
import ipaddress
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import stat
import subprocess


VM = "107"
VM_NAME = "flywat-alpha-canary"
PORT = 19446
LIFETIME = 20 * 60
HANDSHAKE_TIMEOUT = 5
SOCKET_PATH = Path("/check/pilot/console.sock")
PING = b"P"
PONG = b"flywat-alpha-canary:107\n"
ATTACH = b"A"


def tls_context(operator):
    if operator:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cafile="worker.crt")
        context.load_cert_chain("lab.crt", "lab.key")
        peer = "worker.crt"
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile="lab.crt")
        context.load_cert_chain("worker.crt", "worker.key")
        peer = "lab.crt"
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return context, ssl.PEM_cert_to_DER_cert(Path(peer).read_text(encoding="ascii"))


def verify_peer(writer, expected):
    if writer.get_extra_info("ssl_object").getpeercert(binary_form=True) != expected:
        raise ConnectionError("Unexpected TLS peer certificate")


async def pump(reader, writer):
    while chunk := await reader.read(65536):
        writer.write(chunk)
        await writer.drain()


async def bridge(reader, writer, upstream, output):
    tasks = [asyncio.create_task(pump(reader, output)),
             asyncio.create_task(pump(upstream, writer))]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def console(reader, writer):
    ticket = secrets.token_urlsafe(12)
    child = await asyncio.create_subprocess_exec(
        "sudo", "-n", "--preserve-env=LC_PVE_TICKET", "qm", "vncproxy", VM,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env={**os.environ, "LC_PVE_TICKET": ticket},
    )
    try:
        writer.write(ticket[:8].encode("ascii"))
        await writer.drain()
        await bridge(reader, writer, child.stdout, child.stdin)
    finally:
        child.stdin.close()
        try:
            await asyncio.wait_for(child.wait(), 1)
        except (TimeoutError, asyncio.CancelledError):
            with contextlib.suppress(ProcessLookupError):
                child.kill()
            await child.wait()
            raise


async def operator(host, allowed):
    config = await asyncio.create_subprocess_exec(
        "sudo", "-n", "qm", "config", VM,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    output, _ = await config.communicate()
    if config.returncode or f"name: {VM_NAME}".encode() not in output.splitlines():
        raise RuntimeError("VM 107 could not be verified as flywat-alpha-canary")

    context, peer = tls_context(operator=True)
    active = asyncio.Lock()

    async def accept(reader, writer):
        if ipaddress.ip_address(writer.get_extra_info("peername")[0]) != allowed:
            return
        verify_peer(writer, peer)
        async with asyncio.timeout(HANDSHAKE_TIMEOUT):
            command = await reader.readexactly(1)
            if command == PING:
                writer.write(PONG)
                await writer.drain()
                return
        if command == ATTACH and not active.locked():
            async with active:
                await console(reader, writer)

    async with live_handlers(accept) as handler:
        server = await asyncio.start_server(
            handler, str(host), PORT, ssl=context,
            ssl_handshake_timeout=HANDSHAKE_TIMEOUT, ssl_shutdown_timeout=1,
        )
        async with server:
            print("Operator relay ready", flush=True)
            await server.serve_forever()


@contextlib.asynccontextmanager
async def live_handlers(handle):
    tasks = set()
    stopping = False

    async def run(reader, writer):
        try:
            await handle(reader, writer)
        except (OSError, TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            try:
                with contextlib.suppress(OSError):
                    await writer.wait_closed()
            finally:
                writer.transport.abort()

    def start(reader, writer):
        if stopping:
            writer.transport.abort()
            return
        task = asyncio.create_task(run(reader, writer))
        tasks.add(task)
        task.add_done_callback(tasks.discard)

    try:
        yield start
    finally:
        stopping = True
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@contextlib.contextmanager
def private_socket():
    directory = SOCKET_PATH.parent.lstat()
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_mode & 0o077
            or directory.st_uid != os.geteuid()):
        raise PermissionError("A private pilot directory owned by the broker user is required")

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as endpoint:
        endpoint.bind(str(SOCKET_PATH))
        bound = SOCKET_PATH.lstat()
        try:
            SOCKET_PATH.chmod(0o600)
            yield endpoint
        finally:
            with contextlib.suppress(FileNotFoundError):
                current = SOCKET_PATH.lstat()
                if (current.st_dev, current.st_ino) == (bound.st_dev, bound.st_ino):
                    SOCKET_PATH.unlink()


async def worker(host):
    context, peer = tls_context(operator=False)
    active = asyncio.Lock()

    @contextlib.asynccontextmanager
    async def connect(command):
        async with asyncio.timeout(HANDSHAKE_TIMEOUT):
            reader, writer = await asyncio.open_connection(
                str(host), PORT, ssl=context, server_hostname="flywat-operator",
                ssl_handshake_timeout=HANDSHAKE_TIMEOUT, ssl_shutdown_timeout=1,
            )
            try:
                verify_peer(writer, peer)
                writer.write(command)
                await writer.drain()
            except BaseException:
                writer.transport.abort()
                raise
        try:
            yield reader, writer
        finally:
            writer.transport.abort()

    async def heartbeat():
        async with asyncio.timeout(HANDSHAKE_TIMEOUT):
            async with connect(PING) as (reader, _):
                if await reader.readexactly(len(PONG)) != PONG:
                    raise ConnectionError("Unexpected operator heartbeat")

    async def attach(reader, writer):
        if not active.locked():
            async with active:
                async with connect(ATTACH) as (upstream, output):
                    await bridge(reader, writer, upstream, output)

    await heartbeat()
    async with live_handlers(attach) as handler:
        with private_socket() as endpoint:
            async with await asyncio.start_unix_server(handler, sock=endpoint):
                print("Private console relay ready", flush=True)
                while True:
                    await asyncio.sleep(5)
                    await heartbeat()


async def main(args):
    os.umask(0o077)
    main_task = asyncio.current_task()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, main_task.cancel)
    lifetime = asyncio.timeout(LIFETIME)
    try:
        async with lifetime:
            if args.role == "operator":
                await operator(args.host, args.allowed)
            else:
                await worker(args.host)
    except TimeoutError:
        if not lifetime.expired():
            raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    roles = parser.add_subparsers(dest="role", required=True)
    server_parser = roles.add_parser("operator")
    server_parser.add_argument("host", type=ipaddress.ip_address)
    server_parser.add_argument("allowed", type=ipaddress.ip_address)
    worker_parser = roles.add_parser("worker")
    worker_parser.add_argument("host", type=ipaddress.ip_address)
    args = parser.parse_args()
    if args.host.is_unspecified:
        parser.error("a specific PVE LAN IP is required")
    try:
        asyncio.run(main(args))
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    except (RuntimeError, OSError, asyncio.IncompleteReadError) as error:
        parser.exit(1, f"Relay stopped ({type(error).__name__})\n")
