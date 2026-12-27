"""Run via qualify-turn.sh. Synthetic ICE transport only, without Cloudflare or live users."""

import asyncio
import base64
from contextlib import contextmanager
import errno
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time

import aioice
from aioice.ice import TransportPolicy

TURN = "192.0.2.1"
HOSTS = ("192.0.2.2", "192.0.2.3")
LISTENER = (TURN, 3478)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def check_path(blocked):
    # Independent check of both directions before allowing ICE to start.
    for src, dst in [HOSTS, HOSTS[::-1]]:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind((src, 0))
            try:
                probe.connect((dst, 9))
            except OSError as error:
                if not blocked or error.errno not in (errno.EPERM, errno.EACCES):
                    raise
            else:
                require(not blocked, "direct path was not blocked")


@contextmanager
def server(binary, secret, browser):
    expected = {"lo", "turntest0"} if browser else {"lo"}
    require({name for _, name in socket.if_nameindex()} == expected,
            "run in the test network namespace")
    with tempfile.TemporaryDirectory(prefix="flyw8t-ice-") as name:
        directory = Path(name)
        config = directory / "turn.conf"
        config.write_text(f"""realm=qualification.invalid
listening-ip={TURN}
relay-ip={TURN}
listening-port=3478
use-auth-secret
static-auth-secret={secret}
userdb={directory}/turn.db
pidfile={directory}/turn.pid
log-file=stdout
no-cli
no-tcp
no-tcp-relay
no-tls
no-dtls
no-multicast-peers
relay-threads=1
user-quota=2
total-quota=8
min-port=49160
max-port=49191
""")
        # Keep ephemeral credentials off argv and out of CI output.
        proc = subprocess.Popen(
            [binary, "-c", str(config)], cwd=directory,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            for _ in range(100):
                require(proc.poll() is None, "coturn exited during startup")
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    try:
                        probe.bind(LISTENER)
                    except OSError as error:
                        if error.errno != errno.EADDRINUSE:
                            raise
                        break
                time.sleep(0.05)
            else:
                raise RuntimeError("coturn did not bind its UDP listener")
            yield
            require(proc.poll() is None, "coturn exited before teardown")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(LISTENER)
    require(not directory.exists(), "temporary credential directory remains")


class Peer(aioice.Connection):
    # Use one real source address per peer. In forced mode also exclude host
    # sockets from local checks, since aioice's RELAY policy only hides them
    # from signaling. All TURN allocations and ICE checks use real sockets.
    async def get_component_candidates(self, component, addresses, timeout=5):
        return await super().get_component_candidates(component, self.addresses, timeout)


def peer(index, secret, forced, ttl=120):
    # Match Flyw8t's per-recipient coturn REST credential shape.
    username = f"{int(time.time()) + ttl}:{secrets.token_hex(16)}"
    signature = hmac.digest(secret.encode(), username.encode(), "sha1")
    conn = Peer(
        ice_controlling=index == 0, use_ipv6=False,
        turn_server=LISTENER, turn_transport="udp", turn_username=username,
        turn_password=base64.b64encode(signature).decode(),
        transport_policy=TransportPolicy.RELAY if forced else TransportPolicy.ALL,
    )
    conn.addresses = [] if forced else [HOSTS[index]]
    return conn


async def exercise(mode, secret):
    forced = mode == "forced"
    check_path(mode == "automatic")
    peers = [peer(index, secret, forced) for index in range(2)]
    allocations = []
    try:
        await asyncio.gather(*(p.gather_candidates() for p in peers))
        for p, other in zip(peers, reversed(peers)):
            kinds = {candidate.type for candidate in p.local_candidates}
            require(kinds == ({"relay"} if forced else {"host", "relay"}),
                    f"{mode} gathered unexpected candidates {sorted(kinds)}")
            p.remote_username, p.remote_password = other.local_username, other.local_password
            for candidate in other.local_candidates:
                if candidate.type == "relay":
                    require(candidate.host == TURN, "unexpected relay address")
                    allocations.append((candidate.host, candidate.port))
                await p.add_remote_candidate(aioice.Candidate.from_sdp(candidate.to_sdp()))
            await p.add_remote_candidate(None)
        await asyncio.gather(*(p.connect() for p in peers))
        # The pinned aioice version exposes selected pairs in _nominated.
        selected = []
        for p in peers:
            pair = p._nominated[1]
            route = (pair.local_candidate.type, pair.remote_candidate.type)
            if mode == "direct":
                require(route == ("host", "host"), "direct path did not win")
            elif forced:
                require(route == ("relay", "relay"), "forced mode leaked a host candidate")
            else:
                require("relay" in route, "automatic fallback did not use TURN")
            selected.append("/".join(route))
        for sender, receiver in zip(peers, reversed(peers)):
            for size in (32, 512, 1100):
                payload = b"\x80" + secrets.token_bytes(size - 1)
                await sender.send(payload)
                require(await receiver.recv() == payload, "payload mismatch")
    finally:
        await asyncio.wait_for(asyncio.gather(*(p.close() for p in peers)), 5)
    # Prove deallocation while the server is still alive.
    for allocation in allocations:
        # coturn can acknowledge a zero-lifetime refresh before the relay
        # thread actually releases the UDP socket.
        for _ in range(60):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                try:
                    probe.bind(allocation)
                    break
                except OSError as error:
                    if error.errno != errno.EADDRINUSE:
                        raise
            await asyncio.sleep(0.1)
        else:
            raise RuntimeError(f"{mode} TURN allocation still bound after close")
    print(json.dumps({"mode": mode, "selected": selected, "datagrams": 6,
                      "allocations_released": len(allocations)}), flush=True)


async def qualify(secret, modes):
    expired = peer(0, secret, True, ttl=-120)
    try:
        await asyncio.wait_for(expired.gather_candidates(), 8)
        require(not expired.local_candidates, "expired TURN credential accepted")
    finally:
        await asyncio.wait_for(expired.close(), 5)
    for mode in modes:
        print(f"Checking {mode}", flush=True)
        await asyncio.wait_for(exercise(mode, secret), 20)


def video(secret, binary):
    """Use Flyw8t's actual TLS, invitations, credential issuer, WebRTC and Stop checks."""
    require(os.geteuid() != 0, "browser and database must run unprivileged")
    pg = Path(subprocess.check_output(["pg_config", "--bindir"], text=True).strip())
    with tempfile.TemporaryDirectory(prefix="flyw8t-video-") as root:
        data = Path(root) / "data"
        # The ephemeral database is reachable only inside the private netns.
        # Keep its Unix socket in an owner-only directory.
        subprocess.run([pg / "initdb", "-D", data, "-U", "fixture", "--auth=trust",
                        "--no-sync"], check=True, timeout=15, stdout=subprocess.DEVNULL)
        control = [pg / "pg_ctl", "-D", data, "-w", "-t", "10"]
        try:
            subprocess.run([*control, "-l", Path(root) / "postgres.log", "-o",
                            f"-h 127.0.0.1 -p 55432 -k {root}", "start"],
                           check=True, timeout=15)
            for mode, route in [("direct", "Direct"), ("forced", "TURN relay"),
                                ("fallback", "TURN relay")]:
                print(f"Checking browser invitation, playback and Stop ({mode})", flush=True)
                env = dict(os.environ, TMPDIR=root,
                           FLYW8T_TEST_DATABASE_URL="postgres://fixture@127.0.0.1:55432/postgres",
                           FLYW8T_TEST_PHONE_ROUTE=mode, FLYW8T_TURN_PROVIDER="coturn",
                           FLYW8T_TURN_URLS=json.dumps([f"turn:{TURN}:3478?transport=udp"]),
                           FLYW8T_TURN_SECRET=secret,
                           FLYW8T_TURN_FORCE_RELAY="true" if mode == "forced" else "false")
                test = "mobile_invitation_and_signed_out_setup"
                result = subprocess.run(
                    ["dbus-run-session", "--", binary, "--ignored", "--exact", test, "--show-output"],
                    text=True, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90,
                )
                # Never forward browser output, which could include an invitation URL.
                proof = f"Mode {mode}, selected route {route}."
                if (result.returncode or proof not in result.stdout
                        or "test result: ok. 1 passed" not in result.stdout):
                    location = re.search(r"support_browser(?:/[a-z_]+)?\.rs:\d+:\d+", result.stdout)
                    reason = location.group() if location else "missing passing route evidence"
                    raise RuntimeError(f"browser {mode} failed at {reason}")
                print(proof, flush=True)
        finally:
            if (data / "postmaster.pid").exists():
                subprocess.run([*control, "stop", "-m", "immediate"], check=True, timeout=15)


if __name__ == "__main__":
    require(aioice.__version__ == "0.10.1", "install aioice==0.10.1")
    key = secrets.token_hex(32)
    browser = sys.argv[2] == "browser"
    with server(sys.argv[1], key, browser):
        if browser:
            video(key, sys.argv[3])
        else:
            asyncio.run(qualify(key, sys.argv[2:]))
            print("Expired credential rejected.")
    print("Listener closed and temporary credentials removed.")
