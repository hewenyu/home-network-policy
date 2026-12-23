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


def verify_mode(path, image, allowlist=None):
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
        mode = 'combined-list'
        if allowlist is not None:
            mode = 'separate-whitelist-filter'
            local_exceptions = {line.strip() for line in allowlist.read_text().splitlines()
                                if line.strip() and not line.lstrip().startswith(('!', '#'))}
            if not local_exceptions or any(not rule.startswith('@@||') or
                                           not rule.endswith('^$important')
                                           for rule in local_exceptions):
                raise ValueError('Standalone allowlist must contain only important domain exceptions')
            # Remove local exceptions from the block-list fixture. Otherwise the
            # combined list could hide a broken whitelist subscription.
            block_rules = [line for line in path.read_text().splitlines()
                           if line.strip() not in local_exceptions]
            config['user_rules'] = config['user_rules'][len(path.read_text().splitlines()):]
            config['filtering']['filters_update_interval'] = 0
            config['filters'] = [{'enabled': True, 'url': 'https://policy-test.invalid/block.txt',
                                  'name': 'test-blocks', 'id': 1}]
            config['whitelist_filters'] = [
                {'enabled': True, 'url': 'https://policy-test.invalid/allowlist.txt',
                 'name': 'test-local-allowlist', 'id': 2}]
            cached_filters = Path(folder, 'work/data/filters')
            cached_filters.mkdir(parents=True)
            (cached_filters / '1.txt').write_text('\n'.join(block_rules) + '\n')
            (cached_filters / '2.txt').write_text(allowlist.read_text())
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
                'tnc0-aliec2.zijieapi.com': 'allow',
                'tnc0-alisc1.zijieapi.com': 'allow',
                'tnc3-bjlgy.zijieapi.com': 'allow',
                'tnc0-bjlgy.zijieapi.com': 'block',
                'pc-mon.zijieapi.com': 'block',
                'mon.zijieapi.com': 'block',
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
            print(json.dumps({'engine': image, 'mode': mode, 'checks': results}, ensure_ascii=False))
        except Exception:
            logs = subprocess.run(['docker', 'logs', '--tail', '15', name], capture_output=True, text=True)
            print(logs.stdout, logs.stderr)
            raise
        finally:
            subprocess.run(['docker', 'rm', '--force', name], capture_output=True, timeout=30)


def verify(path, image, allowlist=None):
    verify_mode(path, image)
    if allowlist is not None:
        verify_mode(path, image, allowlist)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('list', type=Path)
    parser.add_argument('--allowlist', type=Path,
                        help='Also test an actual whitelist subscription against the list with local exceptions removed')
    parser.add_argument('--image', default='adguard/adguardhome:v0.107.62')
    args = parser.parse_args()
    verify(args.list, args.image, args.allowlist)
