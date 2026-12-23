#!/usr/bin/env python3
"""Build an auditable AdGuard DNS list; never execute downloaded content."""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DOMAIN = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}"
RULE = re.compile(r"(@@)?\|\|(" + DOMAIN + r")\^(\$important)?", re.I)
MAX_BYTES = 30_000_000


def digest(data):
    return hashlib.sha256(data).hexdigest()


def auth_config(token):
    if not token or any(ord(c) < 33 or ord(c) > 126 for c in token):
        raise ValueError('Invalid token encoding')
    return 'header = ' + json.dumps('Authorization: Bearer ' + token) + '\n'


def parse(text, *, local=False):
    blocks, allows, skipped = set(), set(), []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(('!', '#', '[Adblock')):
            continue
        match = RULE.fullmatch(line)
        # A DNS-only union must not widen URL-, device- or query-type-specific rules.
        # Upstream modifiers are not silently stripped, including important/badfilter.
        if not match or (match[3] and not local):
            if local:
                raise ValueError('Unsupported local rule: ' + line)
            skipped.append(line)
            continue
        domain = match[2].lower()
        (allows if match[1] else blocks).add(domain)
    return blocks, allows, skipped


def suffixes(domain):
    labels = domain.split('.')
    return ['.'.join(labels[i:]) for i in range(len(labels) - 1)]


def download(url, raw_api=False):
    if not url.startswith(('https://api.github.com/', 'https://raw.githubusercontent.com/')):
        raise ValueError('Unapproved download host')
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'response'
        args = ['curl', '--fail', '--silent', '--show-error', '--location',
                '--proto', '=https', '--proto-redir', '=https', '--connect-timeout', '8',
                '--max-time', '45', '--retry', '2', '--retry-max-time', '100',
                '--max-filesize', str(MAX_BYTES), '--output', str(path), url]
        if raw_api:
            args += ['--header', 'Accept: application/vnd.github.raw+json']
        # Token is read from stdin config rather than command arguments / logs.
        config = ''
        if url.startswith('https://api.github.com/') and os.environ.get('GH_TOKEN'):
            token = os.environ['GH_TOKEN']
            args += ['--config', '-']
            config = auth_config(token)
        result = subprocess.run(args, input=config, text=True, capture_output=True, timeout=115)
        if result.returncode:
            raise RuntimeError('Download failed: ' + url + ' (' + str(result.returncode) + ')')
        data = path.read_bytes()
        if len(data) > MAX_BYTES or b'<html' in data[:1000].lower():
            raise ValueError('Invalid download body: ' + url)
        return data


def fetch_source(source, cache, offline):
    name = source['id']
    path = cache / (name + '.txt')
    meta_path = cache / (name + '.json')
    if offline:
        data = path.read_bytes()
        meta = json.loads(meta_path.read_text())
        if digest(data) != meta['sha256']:
            raise ValueError('Cached hash mismatch: ' + name)
        if any(meta.get(k) != source[k] for k in ('repo', 'branch', 'path')):
            raise ValueError('Cached source differs from manifest: ' + name)
    else:
        commit = json.loads(download('https://api.github.com/repos/' + source['repo']
                                     + '/commits/' + source['branch']))['sha']
        if not re.fullmatch('[a-f0-9]{40}', commit):
            raise ValueError('Invalid revision')
        url = 'https://raw.githubusercontent.com/' + source['repo'] + '/' + commit + '/' + source['path']
        try:
            data = download(url)
        except (RuntimeError, subprocess.TimeoutExpired):
            # Official API fallback for the exact same pinned file, never a mirror.
            data = download('https://api.github.com/repos/' + source['repo']
                            + '/contents/' + source['path'] + '?ref=' + commit, raw_api=True)
        meta = {k: source[k] for k in ('id', 'repo', 'branch', 'path', 'license')}
        meta.update(commit=commit, url=url, sha256=digest(data))
    blocks, allows, skipped = parse(data.decode('utf-8-sig'))
    count = len(blocks) + len(allows)
    if len(blocks) < source['min_rules'] or count > 1_000_000:
        raise ValueError('Unexpected source size: ' + name)
    if len(skipped) > max(100, count * 0.05):
        raise ValueError('Too many unsupported rules: ' + name)
    meta.update(block_count=len(blocks), allow_count=len(allows), skipped_count=len(skipped))
    # Failed sources never replace a valid published list. Cache is only a build aid.
    cache.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + '\n')
    return meta, blocks, allows, skipped


def local_policy():
    blocks, bad_allows, _ = parse((ROOT / 'policy/dns-block.txt').read_text(), local=True)
    bad_blocks, allows, _ = parse((ROOT / 'policy/dns-allow.txt').read_text(), local=True)
    if bad_allows or bad_blocks:
        raise ValueError('Local rules in wrong file')
    for domain in blocks:
        if set(suffixes(domain)) & allows:
            raise ValueError('Local allow shadows local block: ' + domain)
    return blocks, allows


def compile_allowlist(local_allows):
    return ['@@||' + d + '^$important' for d in sorted(local_allows)]


def compile_rules(results, local_blocks, local_allows):
    blocks, allows = set(), set()
    for _, source_blocks, source_allows, _ in results:
        blocks.update(source_blocks)
        allows.update(source_allows)
    # Preserve all upstream expressions verbatim. In particular, dropping badfilter
    # or exact-match exceptions can make a merged list more aggressive than its source.
    passthrough = {rule for _, _, _, extra in results for rule in extra}
    # Local important blocks outrank upstream exceptions; local important allow
    # deliberately permits a narrower child of a broad upstream block.
    lines = ['||' + d + '^' for d in sorted(blocks - local_blocks)]
    lines += ['@@||' + d + '^' for d in sorted(allows - local_allows)]
    lines += sorted(passthrough)
    lines += ['||' + d + '^$important' for d in sorted(local_blocks)]
    lines += compile_allowlist(local_allows)
    return lines


def check_growth(previous, current):
    old_sources = {s['id']: s for s in previous['sources']}
    for source in current['sources']:
        old = old_sources.get(source['id'])
        if old and abs(source['block_count'] - old['block_count']) > max(100, old['block_count'] * 0.25):
            raise ValueError('Source count changed by >25%: ' + source['id'])


def build(output, cache, offline=False, previous=None):
    config = json.loads((ROOT / 'upstreams.json').read_text())
    sources = config['sources']
    if len({s['id'] for s in sources}) != len(sources):
        raise ValueError('Duplicate source ID')
    local_blocks, local_allows = local_policy()
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(fetch_source, s, cache, offline) for s in sources]
        results = [f.result() for f in futures]
    rules = compile_rules(results, local_blocks, local_allows)
    report = {'schema': 1, 'policy_revision': os.environ.get('POLICY_COMMIT', 'local-uncommitted'),
              'sources': [r[0] for r in results], 'rule_count': len(rules),
              'local_block_count': len(local_blocks), 'local_allow_count': len(local_allows),
              'policy_sha256': {p: digest((ROOT / p).read_bytes()) for p in
                                ['policy/dns-block.txt', 'policy/dns-allow.txt', 'upstreams.json']}}
    if previous:
        check_growth(json.loads(previous.read_text()), report)
    header = ['! Title: Yueban Home Network DNS Policy', '! Expires: 24 hours',
              '! Homepage: https://github.com/hewenyu/home-network-policy',
              '! License: GPL-3.0; upstream attribution in report.json and README.md',
              '! Local exceptions are maintained in policy/dns-allow.txt']
    for meta, _, _, _ in results:
        header.append('! Source: ' + meta['url'])
    text = '\n'.join(header + rules) + '\n'
    report['output_sha256'] = digest(text.encode())
    allowlist_text = '\n'.join([
        '! Title: Yueban Home Network DNS Allowlist', '! Expires: 24 hours',
        '! Homepage: https://github.com/hewenyu/home-network-policy',
        '! Generated only from policy/dns-allow.txt; DNS exceptions do not change routing',
    ] + compile_allowlist(local_allows)) + '\n'
    report['allowlist_sha256'] = digest(allowlist_text.encode())
    report['local_allow_conflicts'] = {
        domain: [m['id'] for m, b, _, _ in results if set(suffixes(domain)) & b]
        for domain in sorted(local_allows)}
    output.mkdir(parents=True, exist_ok=True)
    (output / 'adguard.txt').write_text(text)
    (output / 'allowlist.txt').write_text(allowlist_text)
    (output / 'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    (output / 'passthrough.json').write_text(json.dumps({r[0]['id']: r[3] for r in results}, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'rules': len(rules), 'sha256': report['output_sha256'],
                      'local_allow_conflicts': report['local_allow_conflicts']}, ensure_ascii=False))
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, default=ROOT / 'build')
    parser.add_argument('--cache', type=Path, default=ROOT / '.cache')
    parser.add_argument('--offline', action='store_true')
    parser.add_argument('--previous', type=Path)
    args = parser.parse_args()
    build(args.output, args.cache, args.offline, args.previous)
