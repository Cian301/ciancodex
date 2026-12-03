"""Inspect, configure, and launch a dedicated Windows Brave profile."""
import argparse
import ctypes
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
import sys
import time

SCRIPTS = Path(__file__).resolve().parent
PROFILE = 'BraveProfile'
POLICY = 'disable_non_proxied_udp'
PORTS = (17894, 17895, 17896)
SHORTCUT = 'Brave Fixed Exit.lnk'
RUNTIME_FILES = ('deploy.py', 'gateway.py', 'ingress_follow.py', 'accept.py', 'acceptance.html')


def powershell(code, *, env=None):
    clean = (env if env is not None else os.environ).copy()
    for variable in tuple(clean):
        if variable.upper() == 'PSMODULEPATH':
            del clean[variable]
    executable = Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    result = subprocess.run(
        [str(executable), '-NoProfile', '-NonInteractive', '-Command',
         '[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)\n$ErrorActionPreference="Stop"\n' + code],
        env=clean, capture_output=True, timeout=18, encoding='utf-8',
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if result.returncode != 0:
        raise ValueError('Local Windows inventory command failed. Check the built-in Windows PowerShell and permissions.')
    return result.stdout.strip()


def read_json(path, *, missing=False):
    try:
        value = json.loads(path.read_text(encoding='utf-8-sig'))
    except FileNotFoundError:
        if missing:
            return {}
        raise
    if not isinstance(value, dict):
        raise ValueError('Expected a JSON object')
    return value


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def physical(path):
    path = Path(path).absolute()
    if path.resolve() != path or any(p.is_symlink() or p.is_junction() for p in (path, *path.parents)):
        raise ValueError('Use a physical local path without junctions')
    return path


def official_brave():
    executable = physical(Path(os.environ['LOCALAPPDATA']) /
                          'BraveSoftware/Brave-Browser/Application/brave.exe')
    if not executable.is_file():
        raise ValueError('Official user-level Brave is missing')
    env = os.environ | {'CIANCODEX_CHECK_BRAVE': str(executable)}
    details = json.loads(powershell("""
        $p=$env:CIANCODEX_CHECK_BRAVE
        $s=Get-AuthenticodeSignature -LiteralPath $p
        [pscustomobject]@{status=$s.Status.ToString();publisher=$s.SignerCertificate.Subject;
                          version=(Get-Item -LiteralPath $p).VersionInfo.ProductVersion} |
            ConvertTo-Json -Compress
    """, env=env))
    if details['status'] != 'Valid' or not re.search(r'(?:^|,\s*)CN="?Brave Software(?:,|\s) Inc\.?', details['publisher'] or '', re.I):
        raise ValueError('Brave Authenticode signature or publisher is invalid')
    return {'executable': str(executable), 'sha256': digest(executable), 'version': details['version']}


def ports():
    rows = powershell("""
        $rows=@(Get-NetTCPConnection -State Listen | Where-Object LocalPort -in @(17894,17895,17896) |
            Select-Object LocalAddress,LocalPort,OwningProcess)
        ConvertTo-Json -InputObject $rows -Compress
    """)
    return json.loads(rows)


def find_core(override):
    if override:
        found = [physical(override)]
    else:
        lines = powershell("""
            Get-CimInstance Win32_Process |
                Where-Object { $_.Name -in @('clash-verge.exe','verge-mihomo.exe','mihomo.exe') } |
                ForEach-Object {
                    if ($_.ExecutablePath) {
                        Join-Path (Split-Path -Parent $_.ExecutablePath) 'verge-mihomo.exe'
                        Join-Path (Split-Path -Parent $_.ExecutablePath) 'mihomo.exe'
                    }
                } | Sort-Object -Unique
        """)
        found = sorted({physical(line) for line in lines.splitlines() if Path(line).is_file()})
    found = [p for p in found if p.name.lower() in ('verge-mihomo.exe', 'mihomo.exe') and p.is_file()]
    if len(found) != 1:
        raise ValueError('Identify one official local Clash Verge Rev/Mihomo executable with --core')
    return found[0]


def inspect(args):
    inventory = {'python': platform.python_version(), 'architecture': platform.machine(),
                 'runtime_exists': args.root.exists(), 'ports': ports(), 'select_groups': []}
    try:
        inventory['brave'] = official_brave()
    except ValueError as error:
        inventory['brave_requirement'] = str(error)
    try:
        inventory['core'] = str(find_core(args.core))
    except ValueError as error:
        inventory['core_requirement'] = str(error)
    try:
        from ingress_follow import FollowError, get_main_snapshot, select_ingress
    except ImportError:
        inventory['python_requirement'] = 'PyYAML is missing in this interpreter'
    else:
        try:
            snapshot = get_main_snapshot(args.clash_dir)
            for group in snapshot['main'].get('proxy-groups', []):
                if isinstance(group, dict) and group.get('type') == 'select' and isinstance(group.get('name'), str):
                    try:
                        select_ingress(None, snapshot['main'], snapshot['live'], snapshot['mode'],
                                       selection_group=group['name'])
                    except FollowError:
                        continue
                    inventory['select_groups'].append(group['name'])
        except (FollowError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            inventory['clash_requirement'] = 'Start Clash and verify live controller, selected SOCKS5, and concrete dialer'
    print(json.dumps(inventory, ensure_ascii=False, indent=2))


def browser_args(root, url='about:blank', extra=()):
    profile = physical(root / PROFILE)
    if read_json(profile / 'Default/Preferences').get('webrtc', {}).get('ip_handling_policy') != POLICY:
        raise ValueError('Dedicated WebRTC preference is invalid')
    if read_json(profile / 'Local State').get('dns_over_https', {}).get('mode') != 'off':
        raise ValueError('Dedicated Secure DNS mode is invalid')
    return [
        '--user-data-dir=' + str(profile), '--profile-directory=Default', '--no-first-run',
        '--no-default-browser-check', '--disable-background-mode',
        '--proxy-server=http://127.0.0.1:17894', '--proxy-bypass-list=<-loopback>',
        '--disable-quic', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
        '--force-webrtc-ip-handling-policy=' + POLICY,
        *extra, url,
    ]


def browser_binary(root):
    binding = read_json(root / 'runtime.json')['brave']
    official = Path(os.environ['LOCALAPPDATA']) / 'BraveSoftware/Brave-Browser/Application/brave.exe'
    executable = physical(binding['executable'])
    if executable != official or digest(executable) != binding['sha256']:
        raise ValueError('Brave changed. Run a fresh signature check and revalidate the dedicated profile.')
    return executable


def dedicated_open(root):
    env = os.environ | {'CIANCODEX_PROFILE': str(root / PROFILE)}
    result = powershell("""
        $path=$env:CIANCODEX_PROFILE
        $count=@(Get-CimInstance Win32_Process -Filter "Name='brave.exe'" |
            Where-Object { $_.CommandLine -and $_.CommandLine.IndexOf($path,[StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count
        [string]$count
    """, env=env)
    return int(result) > 0


def setup(args):
    import yaml
    from ingress_follow import atomic_json, get_main_snapshot, select_ingress, validate_template
    expected = ipaddress.ip_address(args.exit_ip)
    if expected.version != 4 or not expected.is_global:
        raise ValueError('Supply the expected exact public IPv4')
    if args.exit_country is not None and not re.fullmatch(r'[A-Z]{2}', args.exit_country):
        raise ValueError('Supply a two-letter country code such as JP')
    if args.root.exists():
        raise ValueError('Runtime already exists. Preserve it and use verify or a separate staging directory.')
    if ports():
        raise ValueError('A dedicated port is occupied. Identify its owner before continuing.')
    brave = official_brave()
    core = find_core(args.core)
    first = get_main_snapshot(args.clash_dir)
    second = get_main_snapshot(args.clash_dir)
    selected = [select_ingress(None, item['main'], item['live'], item['mode'], selection_group=args.group)
                for item in (first, second)]
    if selected[0][0] != selected[1][0]:
        raise ValueError('Clash selection changed during inspection')
    chain = selected[0][0] | {
        'mode': 'rule', 'mixed-port': 17895, 'allow-lan': False, 'bind-address': '127.0.0.1',
        'ipv6': False, 'log-level': 'silent', 'external-controller': '127.0.0.1:17896',
        'secret': secrets.token_hex(32), 'rules': ['MATCH,PINNED-RESIDENTIAL'],
    }
    validate_template(chain)
    stage = args.root.with_name(args.root.name + '.stage-' + secrets.token_hex(6))
    stage.mkdir(parents=True, exist_ok=False)
    try:
        for name in RUNTIME_FILES:
            shutil.copyfile(SCRIPTS / name, stage / name)
        (stage / 'core').mkdir()
        (stage / 'core/config.yaml').write_text(yaml.safe_dump(chain, allow_unicode=True, sort_keys=False),
                                                encoding='utf-8')
        (stage / PROFILE / 'Default').mkdir(parents=True)
        (stage / 'downloads').mkdir()
        for name, value in {
            'runtime.json': {'expected_ip': str(expected), 'expected_country': args.exit_country,
                             'main_config_dir': str(args.clash_dir),
                             'brave': brave, 'core_executable': str(core), 'core_sha256': digest(core)},
            'ingress-follow-policy.json': {'schema': 1, 'mode': 'manual-group', 'group': args.group},
            f'{PROFILE}/Default/Preferences': {
                'webrtc': {'ip_handling_policy': POLICY},
                'download': {'default_directory': str(args.root / 'downloads'), 'prompt_for_download': False},
            },
            f'{PROFILE}/Local State': {'dns_over_https': {'mode': 'off'}},
        }.items():
            if not atomic_json(stage / name, value) or read_json(stage / name) != value:
                raise ValueError('Configuration was not written and verified')
        stage.rename(args.root)
    except BaseException:
        if stage.is_dir() and stage.resolve() == stage and stage.parent == args.root.parent:
            shutil.rmtree(stage)
        raise
    print(json.dumps({'configured': str(args.root), 'brave_version': brave['version'],
                      'group': args.group, 'expected_ip': str(expected),
                      'expected_country': args.exit_country, 'verified': False}, ensure_ascii=False))


def state(root):
    try:
        return read_json(root / 'status.json', missing=True)
    except (OSError, ValueError):
        return {}


def ready_status(value, owner, expected_hash):
    stamp = value.get('updated')
    return (value.get('mode') == 'monitor-only' and value.get('pid') == owner
            and value.get('source_sha256') == expected_hash and value.get('forwarding_allowed') is True
            and type(stamp) in (int, float) and 0 <= time.time() - stamp < 5)


def ensure_gateway(root):
    import msvcrt
    script = physical(root / 'gateway.py')
    code_hash = digest(script)
    with (root / 'launcher.lock').open('a+b') as lock:
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        if (root / 'network-stop').exists():
            raise ValueError('Dedicated gateway is manually stopped')
        occupied = ports()
        front = [row for row in occupied if row['LocalPort'] == PORTS[0]]
        child = None
        if front:
            previous = state(root)
            owner = previous.get('pid')
            if (len(front) != 1 or front[0]['LocalAddress'] != '127.0.0.1' or front[0]['OwningProcess'] != owner
                    or previous.get('source_sha256') != code_hash or previous.get('mode') != 'monitor-only'):
                raise ValueError('An unverified process owns 17894')
        else:
            if occupied:
                raise ValueError('Another process owns a dedicated core port')
            with (root / 'gateway.log').open('ab') as log:
                child = subprocess.Popen(
                    [str(Path(sys.executable).with_name('python.exe')), '-B', str(script)], cwd=root,
                    stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                    creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP,
                )
            owner = child.pid
        deadline = time.monotonic() + 28
        while time.monotonic() < deadline:
            if (root / 'network-stop').exists() or (child is not None and child.poll() is not None):
                raise ValueError('Dedicated gateway stopped. Inspect its local logs.')
            if ready_status(state(root), owner, code_hash):
                front = [row for row in ports() if row['LocalPort'] == PORTS[0]]
                if (len(front) == 1 and front[0]['LocalAddress'] == '127.0.0.1'
                        and front[0]['OwningProcess'] == owner and ready_status(state(root), owner, code_hash)):
                    return
            time.sleep(.25)
    follow = read_json(root / 'ingress-follow-status.json', missing=True)
    raise ValueError('Dedicated route unavailable: ' + str(follow.get('reason', follow.get('state', 'unverified'))))


def launch(root, url='about:blank', extra=()):
    binary = browser_binary(root)
    arguments = browser_args(root, url, extra)
    ensure_gateway(root)
    return subprocess.Popen([str(binary), *arguments], cwd=root, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def file_identity(root):
    values = {'brave': digest(browser_binary(root)),
              'core': digest(Path(read_json(root / 'runtime.json')['core_executable'])),
              'runtime': digest(root / 'runtime.json'), 'follow_policy': digest(root / 'ingress-follow-policy.json')}
    values.update({name: digest(root / name) for name in RUNTIME_FILES})
    return values


def require_live_acceptance(root):
    report = read_json(root / 'acceptance.json')
    if report.get('passed') is not True or report.get('files') != file_identity(root):
        raise ValueError('Run a successful live verification first')


def publish(root):
    require_live_acceptance(root)
    browser_args(root)
    ensure_gateway(root)
    pythonw = Path(sys.executable).with_name('pythonw.exe')
    if not pythonw.is_file():
        raise ValueError('The current Python installation lacks pythonw.exe')
    env = os.environ | {'CIANCODEX_PYTHONW': str(pythonw), 'CIANCODEX_ROOT': str(root),
                        'CIANCODEX_SHORTCUT': SHORTCUT}
    print(powershell("""
        $root=$env:CIANCODEX_ROOT
        $shell=New-Object -ComObject WScript.Shell
        $target=Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) $env:CIANCODEX_SHORTCUT
        $args='-B "'+(Join-Path $root 'deploy.py')+'" launch'
        $link=$shell.CreateShortcut($target)
        if((Test-Path -LiteralPath $target) -and ($link.TargetPath -ne $env:CIANCODEX_PYTHONW -or $link.Arguments -ne $args)) {
            throw 'A different shortcut already exists'
        }
        $link.TargetPath=$env:CIANCODEX_PYTHONW
        $link.Arguments=$args
        $link.WorkingDirectory=$root
        $link.Save()
        $target
    """, env=env))


def main():
    if os.name != 'nt' or platform.machine().lower() not in ('amd64', 'x86_64') or sys.version_info < (3, 12):
        raise ValueError('This skill requires Windows x64 and Python 3.12 or newer')
    local = Path(os.environ['LOCALAPPDATA'])
    default_root = SCRIPTS if (SCRIPTS / 'runtime.json').is_file() else local / 'Ciancodex'
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=default_root)
    parser.add_argument('--clash-dir', type=Path,
                        default=Path(os.environ['APPDATA']) / 'io.github.clash-verge-rev.clash-verge-rev')
    parser.add_argument('--core', type=Path)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('scan')
    configure = commands.add_parser('setup')
    configure.add_argument('--exit-ip', required=True)
    configure.add_argument('--exit-country', type=str.upper, help='Expected two-letter country code from Cloudflare')
    configure.add_argument('--group', required=True)
    for command in ('verify', 'publish', 'launch', 'status', 'stop', 'resume', 'rebind'):
        commands.add_parser(command)
    args = parser.parse_args()
    args.root = physical(args.root)
    args.clash_dir = physical(args.clash_dir)
    if args.command == 'scan':
        inspect(args)
    elif args.command == 'setup':
        setup(args)
    else:
        installed = args.root
        if not (installed / 'runtime.json').is_file():
            raise ValueError('Dedicated runtime is missing')
        if args.command == 'verify':
            sys.path.insert(0, str(installed))
            from accept import verify
            return verify(installed)
        if args.command == 'publish':
            publish(installed)
        if args.command == 'launch':
            require_live_acceptance(installed)
            launch(installed)
        if args.command == 'status':
            print(json.dumps(state(installed), ensure_ascii=False))
        marker = installed / 'network-stop'
        if args.command == 'stop':
            with marker.open('x', encoding='ascii') as file:
                file.write('ciancodex manual stop\n')
        if args.command == 'resume':
            if marker.read_text(encoding='ascii') != 'ciancodex manual stop\n':
                raise ValueError('The stop marker is not owned by ciancodex')
            marker.unlink()
            ensure_gateway(installed)
        if args.command == 'rebind':
            if dedicated_open(installed):
                raise ValueError('Close only the dedicated Brave window before rebinding')
            from ingress_follow import atomic_json
            cfg = read_json(installed / 'runtime.json')
            cfg['brave'] = official_brave()
            if not atomic_json(installed / 'runtime.json', cfg):
                raise ValueError('Brave binding could not be updated')
            print('Brave binding updated. Run verify and publish again.')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        # YAML and subprocess exceptions may embed local credentials and paths.
        message = str(error) if type(error) is ValueError else type(error).__name__
        if sys.stdout is None:
            ctypes.windll.user32.MessageBoxW(None, message, 'Brave Fixed Exit', 0x10)
        else:
            print(message, file=sys.stderr)
        sys.exit(1)

