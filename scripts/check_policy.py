#!/usr/bin/env python3
"""Check the migrated rule sources without interpreting historical AI pins as active routing."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    directory = ROOT / 'policy/mihomo'
    rules = [line[2:].strip() for line in (directory / 'custom-rules.yaml').read_text().splitlines()
             if line.startswith('- ')]
    seen = {}
    for rule in rules:
        kind, domain, target = rule.split(',')
        if kind not in ('DOMAIN', 'DOMAIN-SUFFIX') or target not in ('DIRECT', '线路选择', 'AI 专线', '下载组', 'REJECT'):
            raise ValueError('Unexpected custom rule: ' + rule)
        if (kind, domain) in seen:
            raise ValueError('Duplicate custom matcher: ' + domain)
        seen[kind, domain] = target
    # Stable user-facing decisions, not every historical implementation detail.
    required = {
        ('DOMAIN-SUFFIX', 'npmmirror.com'): 'DIRECT',
        ('DOMAIN', 'github.com'): 'AI 专线',
        ('DOMAIN', 'ssh.github.com'): 'AI 专线',
        ('DOMAIN-SUFFIX', 'dash.cloudflare.com'): 'AI 专线',
        ('DOMAIN-SUFFIX', 'stripe.com'): 'AI 专线',
        ('DOMAIN-SUFFIX', 'grok.com'): '线路选择',
        ('DOMAIN-SUFFIX', 'cursor.com'): '线路选择',
        ('DOMAIN-SUFFIX', 'x.com'): '线路选择',
        ('DOMAIN', 'storage.googleapis.com'): '下载组',
    }
    for key, target in required.items():
        if seen.get(key) != target:
            raise ValueError('Confirmed routing decision changed: ' + str(key))
    manifest = json.loads((directory / 'rules/ai-manifest.json').read_text())
    for name, expected in manifest['files'].items():
        path = directory / 'rules' / name
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected['sha256']:
            raise ValueError('AI source manifest mismatch: ' + name)
        if len(json.loads(path.read_text())) != expected['count']:
            raise ValueError('AI source count mismatch')
    print('Validated custom routing and historical AI source manifest:', len(rules), 'custom rules')


if __name__ == '__main__':
    main()
