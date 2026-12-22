#!/usr/bin/env python3
"""Validate a list with the same AdGuard engine before publication; no production edits."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import uuid


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=120).stdout.strip()


def verify(path, image):
    name = 'home-policy-check-' + uuid.uuid4().hex[:10]
    with tempfile.TemporaryDirectory(prefix='home-policy-') as folder:
        Path(folder, 'work').mkdir()
        config = {
            'http': {'address': '0.0.0.0:3000'},
            'users': [],
            'dns': {'bind_hosts': ['0.0.0.0'], 'port': 53,
                    'upstream_dns': ['127.0.0.1:9'], 'bootstrap_dns': []},
            'filters': [],
            'filtering': {'filtering_enabled': True, 'protection_enabled': True},
            'user_rules': path.read_text().splitlines() + [
                '||parent-policy-test.invalid^',
                '@@||allow.parent-policy-test.invalid^$important',
                '@@||other-policy-test.invalid^',
                '||block.other-policy-test.invalid^$important'],
            'schema_version': 29,
        }
        Path(folder, 'AdGuardHome.yaml').write_text(json.dumps(config))
        try:
            run('docker', 'run', '--detach', '--name', name,
                '--user', str(os.getuid()) + ':' + str(os.getgid()),
                '--sysctl', 'net.ipv4.ip_unprivileged_port_start=0',
                '-p', '127.0.0.1::3000', '-v', folder + ':/config', image,
                '--no-check-update', '--no-etc-hosts', '-c', '/config/AdGuardHome.yaml', '-w', '/config/work')
            port = run('docker', 'port', name, '3000/tcp').rsplit(':', 1)[1]
            base = 'http://127.0.0.1:' + port
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            for attempt in range(60):
                try:
                    with opener.open(base + '/control/filtering/check_host?name=dns.weixin.qq.com.cn', timeout=2) as response:
                        if json.load(response).get('reason') == 'NotFilteredWhiteList':
                            break
                except OSError:
                    time.sleep(0.5)
            else:
                raise RuntimeError('AdGuard test instance did not become ready')
            cases = {
                'dns.weixin.qq.com.cn': 'allow',
                'cps-api.zve.ccwu.cc': 'allow',
                'ddd.zve.ccwu.cc': 'allow',
                'mp.weixin.qq.com': 'pass',
                'servicewechat.com': 'pass',
                'ssl.captcha.qq.com': 'pass',
                'registry.npmmirror.com': 'pass',
                'ixigua.com': 'block',
                'onethingpcs.com': 'block',
                'doubleclick.net': 'block',
                'allow.parent-policy-test.invalid': 'allow',
                'block.other-policy-test.invalid': 'block',
            }
            results = []
            for host, expected in cases.items():
                with opener.open(base + '/control/filtering/check_host?name=' + urllib.parse.quote(host), timeout=8) as response:
                    data = json.load(response)
                reason = data['reason']
                actual = 'block' if reason.startswith('Filtered') else ('allow' if reason == 'NotFilteredWhiteList' else 'pass')
                if actual != expected and not (expected == 'pass' and actual == 'allow'):
                    raise AssertionError(host + ': ' + reason + ' expected ' + expected)
                results.append({'host': host, 'reason': reason})
            print(json.dumps({'engine': image, 'checks': results}, ensure_ascii=False))
        except Exception:
            logs = subprocess.run(['docker', 'logs', '--tail', '15', name], capture_output=True, text=True)
            print(logs.stdout, logs.stderr)
            raise
        finally:
            subprocess.run(['docker', 'rm', '--force', name], capture_output=True, timeout=30)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('list', type=Path)
    parser.add_argument('--image', default='adguard/adguardhome:v0.107.62')
    args = parser.parse_args()
    verify(args.list, args.image)
