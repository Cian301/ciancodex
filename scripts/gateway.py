"""Loopback HTTP proxy with independent fixed-exit monitoring."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import time

from ingress_follow import atomic_json, read_mapping, validate_template

ROOT = Path(__file__).resolve().parent
LOCAL = '127.0.0.1'
PORT, CORE_PORT, CONTROL_PORT = 17894, 17895, 17896
PROBE_BUDGET = 3.5
PROBE_SOURCES = (('www.cloudflare.com', '/cdn-cgi/trace'), ('api.ipify.org', '/'))


class Gateway:
    def __init__(self, root, core, follower):
        self.root, self.core, self.follower = root, core, follower
        self.digest = hashlib.sha256((root / 'ingress_follow.py').read_bytes()).hexdigest()
        self.writers = set()
        self.generation = 0
        self.probe = {'state': 'pending'}
        self.last_probe_warning = None
        self.ready = False
        self.pid = os.getpid()

    def route_ready(self):
        if (self.core.poll() is not None or self.follower.poll() is not None or
                (self.root / 'hold.block').exists() or (self.root / 'network-stop').exists()):
            return False
        try:
            proof = json.loads((self.root / 'ingress-follow-status.json').read_text(encoding='utf-8'))
            return (proof['pid'] == self.follower.pid and proof['source_sha256'] == self.digest
                    and proof['state'] in ('current', 'applied')
                    and 0 <= time.time() - proof['updated_at'] < 3)
        except (OSError, ValueError, KeyError, TypeError):
            return False

    def require_route(self, generation):
        if generation != self.generation or not self.route_ready():
            raise ConnectionError('dedicated_route_unavailable')

    def revoke(self):
        self.generation += 1
        for writer in tuple(self.writers):
            writer.transport.abort()

    async def watch(self):
        published = 0.0
        source = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        while True:
            ready = self.route_ready()
            changed = ready != self.ready
            if self.ready and not ready:
                self.revoke()
            self.ready = ready
            now = time.monotonic()
            if changed or now - published >= 1:
                value = {'mode': 'monitor-only', 'pid': self.pid, 'source_sha256': source,
                         'forwarding_allowed': ready, 'updated': time.time(), 'exit_probe': self.probe,
                         'last_exit_probe_warning': self.last_probe_warning, 'probe_budget_seconds': PROBE_BUDGET}
                try:
                    if atomic_json(self.root / 'status.json', value):
                        published = now
                except OSError:
                    pass
            await asyncio.sleep(.05)

    async def monitor(self, expected):
        index = 0
        while True:
            if self.route_ready():
                host, path = PROBE_SOURCES[index % len(PROBE_SOURCES)]
                index += 1
                generation = self.generation
                started = time.monotonic()
                try:
                    async with asyncio.timeout(PROBE_BUDGET):
                        actual = await measure_exit(host, path)
                    result = {'state': 'match' if actual == expected else 'mismatch', 'ip': actual}
                except TimeoutError:
                    result = {'state': 'timeout'}
                except (OSError, ValueError, KeyError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
                    result = {'state': 'unavailable'}
                if generation == self.generation and self.route_ready():
                    self.probe = result | {'at': time.time(), 'source': host}
                    if result['state'] != 'match':
                        self.last_probe_warning = self.probe
                await asyncio.sleep(max(0.05, 1 - (time.monotonic() - started)))
            else:
                await asyncio.sleep(.25)

    async def pump(self, reader, writer, generation):
        while chunk := await reader.read(65536):
            self.require_route(generation)
            writer.write(chunk)
            await writer.drain()

    async def client(self, reader, writer):
        upstream = None
        forwarding = False
        self.writers.add(writer)
        try:
            header = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 12)
            method, target, version = header.split(b'\r\n', 1)[0].split(b' ')
            if version not in (b'HTTP/1.0', b'HTTP/1.1') or (
                    method.upper() != b'CONNECT' and not target.startswith(b'http://')):
                raise ValueError('explicit_proxy_request_required')
            generation = self.generation
            self.require_route(generation)
            remote, upstream = await asyncio.wait_for(asyncio.open_connection(LOCAL, CORE_PORT, limit=32768), 5)
            self.writers.add(upstream)
            self.require_route(generation)
            upstream.write(header)
            await upstream.drain()
            if method.upper() == b'CONNECT':
                reply = await asyncio.wait_for(remote.readuntil(b'\r\n\r\n'), 8)
                if reply.split(b' ', 2)[1] != b'200':
                    raise ConnectionError('dedicated_core_refused_tunnel')
                self.require_route(generation)
                writer.write(reply)
                await writer.drain()
            forwarding = True
            pumps = [asyncio.create_task(self.pump(reader, upstream, generation)),
                     asyncio.create_task(self.pump(remote, writer, generation))]
            try:
                await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for pump in pumps:
                    pump.cancel()
                await asyncio.gather(*pumps, return_exceptions=True)
        except (OSError, ValueError, IndexError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            if not forwarding and not writer.is_closing():
                writer.write(b'HTTP/1.1 503 Dedicated proxy unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
                try:
                    await writer.drain()
                except OSError:
                    pass
        finally:
            for endpoint in (writer, upstream):
                if endpoint is not None:
                    self.writers.discard(endpoint)
                    endpoint.close()


async def measure_exit(host, path):
    import ipaddress
    reader, writer = await asyncio.open_connection(LOCAL, CORE_PORT, limit=16384)
    try:
        writer.write(f'CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n'.encode('ascii'))
        await writer.drain()
        if (await reader.readuntil(b'\r\n\r\n')).split(b' ', 2)[1:2] != [b'200']:
            raise ConnectionError('measurement_tunnel_refused')
        await writer.start_tls(ssl.create_default_context(), server_hostname=host)
        writer.write(f'GET {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode('ascii'))
        await writer.drain()
        headers = await reader.readuntil(b'\r\n\r\n')
        if headers.split(b' ', 2)[1:2] != [b'200']:
            raise ConnectionError('measurement_http_failed')
        body = bytearray()
        while chunk := await reader.read(2048):
            body.extend(chunk)
            if len(body) > 8192:
                raise ValueError('measurement_body_too_large')
        text = bytes(body).decode('ascii').strip()
        if host == 'www.cloudflare.com':
            text = dict(row.split('=', 1) for row in text.splitlines() if '=' in row)['ip']
        return str(ipaddress.ip_address(text))
    finally:
        writer.transport.abort()


async def serve(root):
    import msvcrt

    cfg = json.loads((root / 'runtime.json').read_text(encoding='utf-8'))
    core_path = Path(cfg['core_executable'])
    with core_path.open('rb') as binary:
        if hashlib.file_digest(binary, 'sha256').hexdigest() != cfg['core_sha256']:
            raise ValueError('Mihomo file changed; verify the official installation again')
    validate_template(read_mapping(root / 'core/config.yaml'))
    lock_path = root / 'gateway-process.lock'
    with lock_path.open('a+b') as lock:
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        if (root / 'network-stop').exists():
            raise ValueError('dedicated gateway is stopped')
        core = follower = gateway = server = None
        tasks = []
        async def client(reader, writer):
            if gateway is None:
                writer.close()
                return
            await gateway.client(reader, writer)
        try:
            # Bind first so a second launcher cannot start another private core.
            server = await asyncio.start_server(client, LOCAL, PORT, limit=32768)
            # Core and controller must also be unused before the child is started.
            for port in (CORE_PORT, CONTROL_PORT):
                with socket.socket() as check:
                    check.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                    check.bind((LOCAL, port))
            with (root / 'core.log').open('ab') as log:
                core = subprocess.Popen(
                    [str(core_path), '-d', str(root / 'core'), '-f', str(root / 'core/config.yaml')],
                    cwd=root, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
            from deploy import ports
            deadline = time.monotonic() + 12
            while True:
                rows = (row for row in await asyncio.to_thread(ports)
                        if row['LocalPort'] in (CORE_PORT, CONTROL_PORT))
                bound = {(row['LocalAddress'], row['LocalPort'], row['OwningProcess']) for row in rows}
                if bound == {(LOCAL, CORE_PORT, core.pid), (LOCAL, CONTROL_PORT, core.pid)}:
                    break
                if core.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError('Dedicated core listener identity unavailable')
                await asyncio.sleep(.15)
            follower = subprocess.Popen(
                [sys.executable, '-B', str(root / 'ingress_follow.py'), '--root', str(root),
                 '--main-dir', cfg['main_config_dir']], cwd=root, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
            )
            gateway = Gateway(root, core, follower)
            tasks = [asyncio.create_task(gateway.watch()), asyncio.create_task(gateway.monitor(cfg['expected_ip']))]
            while not (root / 'network-stop').exists() and core.poll() is None and follower.poll() is None:
                if any(task.done() for task in tasks):
                    raise RuntimeError('dedicated gateway worker stopped')
                await asyncio.sleep(.1)
        finally:
            if gateway is not None:
                gateway.revoke()
            if server is not None:
                server.close()
                await server.wait_closed()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            for child in (follower, core):
                if child is not None and child.poll() is None:
                    child.terminate()
                    await asyncio.to_thread(child.wait, 5)


if __name__ == '__main__':
    asyncio.run(serve(ROOT))

