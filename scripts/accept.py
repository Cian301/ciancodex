"""Run anonymous live egress, DNS, and ICE checks in the dedicated profile."""
import http.client
import ipaddress
import json
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import tempfile
import time

from deploy import PROFILE, dedicated_open, file_identity, launch, powershell, read_json
from ingress_follow import atomic_json

STUN = ('stun.chat.bilibili.com:3478', 'stun.hitv.com:3478', 'stun.miwifi.com:3478',
        'stun.l.google.com:19302', 'stun.cloudflare.com:3478', 'global.stun.twilio.com:3478',
        'stun.nextcloud.com:3478', 'stun.voip.blackberry.com:3478', 'stun.freeswitch.org:3478')


def get_via_gate(host, path):
    for _ in range(3):
        connection = http.client.HTTPSConnection('127.0.0.1', 17894, timeout=8,
                                                  context=ssl.create_default_context())
        connection.set_tunnel(host, 443)
        try:
            connection.request('GET', path, headers={'Connection': 'close'})
            response = connection.getresponse()
            if response.status == 200:
                return response.read(65536)
        except (OSError, http.client.HTTPException):
            time.sleep(.2)
        finally:
            connection.close()
    raise ValueError('External anonymous test is unavailable through the dedicated gateway')


def close_test_window(process):
    if process.poll() is None:
        powershell(f"""
            $p=Get-Process -Id {process.pid} -ErrorAction SilentlyContinue
            if($p) {{ [void]$p.CloseMainWindow() }}
        """)
        try:
            process.wait(timeout=12)
        except subprocess.TimeoutExpired:
            raise ValueError('Close the dedicated anonymous test window normally and rerun verify') from None


def candidate_count(rtc):
    exposed = 0
    for kind in ('events', 'sdp', 'stats'):
        for value in rtc[kind]:
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                exposed += 1  # Includes mDNS host candidates.
            else:
                exposed += not address.is_unspecified
    return exposed


def dns_evidence(log_path, marker):
    doc = read_json(log_path)
    names = {value: name for name, value in doc['constants']['logEventTypes'].items()}
    pattern = re.compile(r'\b\d+\.' + re.escape(marker) + r'\.bash\.ws\b')
    tunnels, local_dns = set(), set()
    for event in doc['events']:
        event_name = names.get(event['type'], '')
        hosts = pattern.findall(json.dumps(event.get('params', {}), ensure_ascii=True))
        if event_name == 'HTTP_TRANSACTION_SEND_TUNNEL_HEADERS':
            tunnels.update(hosts)
        if event_name.startswith(('DNS_TRANSACTION', 'DNS_TASK', 'HOST_RESOLVER_SYSTEM_TASK')):
            local_dns.update(hosts)
    report = json.loads(get_via_gate('bash.ws', f'/dnsleak/test/{marker}?json=2'))
    resolvers = {row['ip'] for row in report if row.get('type') == 'dns'
                 and ipaddress.ip_address(row['ip']).is_global}
    cache = int(powershell(f"@(Get-DnsClientCache | Where-Object Entry -like '*.{marker}.bash.ws').Count"))
    return {'proxied_test_names': len(tunnels), 'browser_local_dns_test_names': len(local_dns),
            'windows_dns_cache_test_names': cache, 'public_recursive_resolvers': len(resolvers)}


def wait_for_result(process, output):
    deadline = time.monotonic() + 80
    while time.monotonic() < deadline and process.poll() is None:
        try:
            return read_json(output)
        except (OSError, ValueError):
            time.sleep(.25)
    raise ValueError('Dedicated Brave did not save the anonymous result. Inspect its test window and download location.')


def verify(root):
    from deploy import ensure_gateway
    if dedicated_open(root):
        raise ValueError('Close the dedicated Brave window normally before live verification')
    if not atomic_json(root / 'acceptance.json', {'passed': False}):
        raise ValueError('Could not start a fresh verification report')
    ensure_gateway(root)
    files = file_identity(root)
    cfg = read_json(root / 'runtime.json')
    run = secrets.token_hex(10)
    name = f'ciancodex-network-{run}.json'
    preferences = read_json(root / PROFILE / 'Default/Preferences')
    if preferences.get('download', {}).get('default_directory') != str(root / 'downloads'):
        raise ValueError('Set the dedicated profile download folder to its runtime downloads directory for verification')
    result_path = root / 'downloads' / name
    marker = get_via_gate('bash.ws', '/id').decode('ascii').strip()
    if not re.fullmatch(r'[A-Za-z0-9]{4,40}', marker):
        raise ValueError('Anonymous DNS provider returned an unexpected test ID')
    external_exit = get_via_gate('www.cloudflare.com', '/cdn-cgi/trace').decode('ascii')
    exit_row = dict(row.split('=', 1) for row in external_exit.splitlines() if '=' in row)
    expected_country = cfg.get('expected_country')
    actual_country = exit_row.get('loc')
    sockets = []
    try:
        with tempfile.TemporaryDirectory(prefix='ciancodex-check-') as temporary:
            page = Path(temporary) / 'check.html'
            netlog = Path(temporary) / 'netlog.json'
            stun = [f'stun:{host}' for host in STUN]
            for family, addr, uri_addr in ((socket.AF_INET, '127.0.0.1', '127.0.0.1'),
                                           (socket.AF_INET6, '::1', '[::1]')):
                incoming = socket.socket(family, socket.SOCK_DGRAM)
                sockets.append(incoming)
                incoming.bind((addr, 0))
                incoming.settimeout(2)
                port = incoming.getsockname()[1]
                with socket.socket(family, socket.SOCK_DGRAM) as control:
                    control.sendto(b'positive-control', (addr, port))
                if incoming.recv(256) != b'positive-control':
                    raise ValueError('Loopback UDP positive control failed')
                stun.append(f'stun:{uri_addr}:{port}')
            settings = {'dns': marker, 'run': run, 'name': name, 'stun': stun}
            page.write_text((root / 'acceptance.html').read_text(encoding='utf-8')
                            .replace('TEST_SETTINGS', json.dumps(settings)), encoding='utf-8')
            process = launch(root, '--app=' + page.as_uri(), ('--log-net-log=' + str(netlog),))
            try:
                measured = wait_for_result(process, result_path)
            finally:
                close_test_window(process)
            if measured.get('error') or measured.get('dns') != marker:
                raise ValueError('Dedicated Brave returned an incomplete test')
            udp = []
            for sock in sockets:
                sock.setblocking(False)
                try:
                    sock.recv(256)
                except BlockingIOError:
                    udp.append(False)
                else:
                    udp.append(True)
            ice = candidate_count(measured['rtc'])
            dns = dns_evidence(netlog, marker)
            passed = (files == file_identity(root)
                      and measured.get('ip') == exit_row.get('ip') == cfg['expected_ip']
                      and (expected_country is None or actual_country == expected_country)
                      and measured['rtc']['complete'] is True and ice == 0 and not any(udp)
                      and dns['proxied_test_names'] >= 2 and dns['public_recursive_resolvers'] > 0
                      and dns['browser_local_dns_test_names'] == dns['windows_dns_cache_test_names'] == 0)
            report = {'passed': passed, 'tested_at': time.time(), 'expected_ip': cfg['expected_ip'],
                      'browser_ip': measured.get('ip'), 'gateway_ip': exit_row.get('ip'),
                      'expected_country': expected_country, 'gateway_country': actual_country,
                      'ice_complete': measured['rtc']['complete'], 'exposed_ice_addresses': ice,
                      'udp_received_ipv4_ipv6': udp, 'dns': dns, 'files': files}
            if not atomic_json(root / 'acceptance.json', report):
                raise ValueError('Could not save the local verification report')
            print(json.dumps({k: v for k, v in report.items() if k != 'files'}, ensure_ascii=False))
            return 0 if passed else 2
    finally:
        for sock in sockets:
            sock.close()
        result_path.unlink(missing_ok=True)

