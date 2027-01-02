#!/usr/bin/env python3
"""Scan tracked Cargo locks without running Cargo or code from the target tree."""

import argparse
import concurrent.futures
import datetime as dt
import hashlib
import html
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import tomllib
import urllib.request

LOCKS = ('Cargo.lock', 'fuzz/protocol/Cargo.lock', 'fuzz/wire-core/Cargo.lock')
POLICY = Path(__file__).with_name('audit-exceptions.json')
VERSION = '0.23.0'
ARCHIVE = f'cargo-audit-x86_64-unknown-linux-gnu-v{VERSION}'
URL = f'https://github.com/rustsec/rustsec/releases/download/cargo-audit/v{VERSION}/{ARCHIVE}.tgz'
SHA256 = 'b77993532b253fcbf550996d7716465ec3d734d4e74e7f87bfb65a19add0fb59'
REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index'
KEY = ('lockfile', 'id', 'crate', 'version', 'source')
WARNINGS = {'notice', 'unmaintained', 'unsound'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def git(root, *args):
    return subprocess.check_output(['git', '--no-pager', '-c', 'core.fsmonitor=false',
                                    '-C', root, *args], timeout=30)


def download(url):
    with urllib.request.urlopen(url, timeout=30) as response:
        return response.read()


class Scanner:
    def __init__(self, work, executable=None):
        self.work = work
        self.db = work / 'db'
        self.tool = executable or work / 'cargo-audit'
        self.env = {'HOME': str(work), 'CARGO_HOME': str(work / 'cargo'),
                    'PATH': os.defpath, 'GIT_CONFIG_NOSYSTEM': '1'}

    def invoke(self, *args):
        # Invoke the subcommand directly: no Cargo discovery, plugins or build.
        return subprocess.run([self.tool, 'audit', *args], cwd=self.work, env=self.env,
                              capture_output=True, timeout=180)

    def refresh(self):
        if self.tool == self.work / 'cargo-audit':
            data = download(URL)
            require(hashlib.sha256(data).hexdigest() == SHA256, 'scanner archive SHA-256 mismatch')
            with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
                self.tool.write_bytes(archive.extractfile(f'{ARCHIVE}/cargo-audit').read())
            self.tool.chmod(0o700)
        version = self.invoke('--version')
        require(version.returncode == 0 and version.stdout.decode().split()[-1:] == [VERSION],
                'wrong cargo-audit version')
        result = self.invoke('update-db', '--db', self.db)
        require(result.returncode == 0, f'update-db exit {result.returncode}: {result.stderr[-400:]!r}')
        return self.revision()

    def revision(self):
        return git(self.db, 'rev-parse', '--verify', 'HEAD').decode().strip()

    def scan(self, path):
        # 0.23.0 --no-fetch uses a local index for yanks. A cold index can
        # report lookup errors even on exit 0. Check the live sparse index below.
        return self.invoke('--db', self.db, '--no-fetch', '--no-yanked', '--json', '--file', path)


def index_entry(name):
    require(re.fullmatch(r'[a-z0-9_-]{1,64}', name), 'invalid crates.io name')
    prefix = str(len(name)) if len(name) < 3 else (
        '3/' + name[0] if len(name) == 3 else name[:2] + '/' + name[2:4])
    data = download(f'https://index.crates.io/{prefix}/{name}')
    return {row['vers']: row['yanked'] for row in map(json.loads, data.splitlines())
            if row['name'].lower() == name}


def yanks(packages, index):
    results = []
    for name, version, source in sorted(packages):
        if not source or source.startswith('git+'):
            continue
        require(source == REGISTRY, f'unsupported registry for {name}')
        found = index[name.lower()].result().get(version)
        require(type(found) is bool, f'incomplete yank lookup: {name} {version}')
        results.append(dict(crate=name, version=version, yanked=found))
    return results


def validate(raw, status, packages, revision):
    report = json.loads(raw)
    db, settings = report['database'], report['settings']
    require(type(db['advisory-count']) is int and db['advisory-count'] > 0
            and db['last-commit'] in (None, revision), 'invalid database')
    count = report['lockfile']['dependency-count']
    require(type(count) is int and count == len(packages) > 0, 'dependency count mismatch')
    require(settings['target_arch'] == settings['target_os'] == settings['ignore'] == []
            and settings['severity'] is None
            and set(settings['informational_warnings']) == WARNINGS, 'filtered audit')
    vulns = report['vulnerabilities']
    items = vulns['list']
    require(isinstance(items, list) and type(vulns['count']) is int and vulns['count'] == len(items)
            and vulns['found'] is bool(items), 'invalid vulnerability count')
    require(status == int(bool(items)), f'unexpected scanner exit {status}')
    warnings = report['warnings']
    require(isinstance(warnings, dict) and warnings.keys() <= WARNINGS
            and all(isinstance(v, list) for v in warnings.values()),
            'invalid warnings')
    for item in items + [w for group in warnings.values() for w in group]:
        p, a = item['package'], item['advisory']
        require((p['name'], p['version'], p['source']) in packages and a['package'] == p['name']
                and re.fullmatch(r'RUSTSEC-\d{4}-\d{4}', a['id']), 'invalid advisory or package')
        patched = item['versions']['patched']
        require(isinstance(patched, list) and all(isinstance(v, str) for v in patched), 'invalid range')
    return items, warnings


def approvals(path):
    entries = json.loads(path.read_text())
    require(isinstance(entries, list), 'expected an array of exceptions')
    result = {}
    for entry in entries:
        for field in (*KEY, 'owner', 'rationale', 'evidence', 'remediation', 'review_sha256', 'expires'):
            require(isinstance(entry[field], str) and entry[field].strip(), f'invalid {field}')
        key = tuple(entry[k] for k in KEY)
        require(key not in result and key[0] in LOCKS, 'duplicate or unknown exception scope')
        require(re.fullmatch('[0-9a-f]{64}', entry['review_sha256']), 'invalid review digest')
        until = dt.datetime.strptime(entry['expires'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=dt.UTC)
        result[key] = (entry, until)
    return result


def review_digest(usage, finding):
    # A conservative re-review trigger, not proof that a feature is unreachable.
    return hashlib.sha256(usage + json.dumps(finding, sort_keys=True).encode()).hexdigest()


def safe(value):
    return html.escape(' '.join(str(value).split())).replace('`', '&#96;').replace('|', '&#124;')


def audit(project, reports, scanner, policy=POLICY):
    summary = [f'## Cargo dependency audit · cargo-audit {VERSION}']
    errors = []
    unapproved = False
    seen = set()
    try:
        allowed = approvals(policy)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        errors.append(f'invalid exception policy: {exc}')
        allowed = {}
    try:
        revision = git(project, 'rev-parse', 'HEAD').decode().strip()
        summary.append(f'Project `{revision}`')
        tracked = set(git(project, 'ls-files', '-z', '--', '*Cargo.lock').decode().split('\0'))
        tracked = {path for path in tracked if Path(path).name == 'Cargo.lock'}
        for path in sorted(tracked.symmetric_difference(LOCKS)):
            errors.append(('unexpected tracked lock: ' if path in tracked else 'missing tracked lock: ') + path)
        scope = ('*.rs', '*.toml', '*Cargo.lock', 'Makefile', '.github/workflows/*', 'scripts/*.sh')
        usage = git(project, 'ls-files', '--stage', '-z', '--', *scope)
        if allowed and git(project, 'diff', '--no-ext-diff', '--name-only', '-z', '--', *scope):
            errors.append('unstaged usage changes: cannot rely on reviewed index')
        snapshot = scanner.refresh()
        require(re.fullmatch('[0-9a-f]{40}', snapshot), 'missing RustSec revision')
        summary.append(f'RustSec `{snapshot}` · separate crates.io yank check')
    except Exception as exc:
        errors.append(f'preflight / RustSec refresh failed: {exc}')
        return finish(reports, summary, errors, True, allowed, seen)

    now = dt.datetime.now(dt.UTC)
    index = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for i, name in enumerate([*LOCKS, *sorted(tracked.difference(LOCKS))]):
            path = project / name
            summary.append(f'### `{safe(name)}`')
            try:
                require(name in tracked and path.resolve() == path and path.is_file(),
                        'missing or indirect lockfile')
                result = scanner.scan(path)
                prefix = reports / str(i)
                prefix.with_suffix('.json').write_bytes(result.stdout)
                prefix.with_suffix('.stderr').write_bytes(result.stderr)
                summary.append(f'Scanner exit {result.returncode} · report `{i}.json`')
                require(scanner.revision() == snapshot, 'RustSec revision changed')
                require(b'error:' not in result.stderr.lower(), 'scanner reported errors on stderr')
                packages = {(p['name'], p['version'], p.get('source', ''))
                            for p in tomllib.loads(path.read_text())['package']}
                items, warnings = validate(result.stdout, result.returncode, packages, snapshot)
                summary.append(f'{len(packages)} packages · {len(items)} vulnerabilities · '
                               f'{sum(map(len, warnings.values()))} advisory warnings')
                for kind, rows in [('vulnerability', items), *warnings.items()]:
                    for row in rows:
                        p = row['package']
                        key = (name, row['advisory']['id'], p['name'], p['version'], p['source'])
                        patched = ', '.join(row['versions']['patched']) or 'no patched range'
                        detail = f'{kind}: {key[1]} · {key[2]} {key[3]} · patched {patched}'
                        if kind == 'vulnerability':
                            digest = review_digest(usage, row)
                            seen.add(key)
                            entry, until = allowed.get(key, ({}, now))
                            ok = now < until and entry.get('review_sha256') == digest
                            unapproved |= not ok
                            detail += ' · temporary exception' if ok else ' · UNAPPROVED'
                            detail += f' · review {digest}'
                        summary.append('- ' + safe(detail))
                for crate, _, source in packages:
                    if source == REGISTRY and crate.lower() not in index:
                        index[crate.lower()] = pool.submit(index_entry, crate.lower())
                checks = yanks(packages, index)
                prefix.with_suffix('.yanks.json').write_text(json.dumps(checks, indent=2))
                summary.append(f'{len(checks)} registry versions checked for yanks')
                for check in checks:
                    if check['yanked']:
                        summary.append('- Yank warning: ' + safe(check['crate'] + ' ' + check['version']))
            except Exception as exc:
                errors.append(f'{name}: incomplete scan: {exc}')
                summary.append('**INCOMPLETE**')
    return finish(reports, summary, errors, unapproved, allowed, seen)


def finish(reports, summary, errors, unapproved, allowed, seen):
    now = dt.datetime.now(dt.UTC)
    for key, (entry, until) in allowed.items():
        remaining = str(until - now).split('.')[0] + ' remaining' if until > now else 'EXPIRED'
        if until <= now:
            unapproved = True
        line = f"{' · '.join(key)} · {entry['owner']} · {entry['expires']} · {remaining}"
        if key not in seen:
            line += ' · not confirmed' if errors else ' · obsolete: remove'
        summary.append('Exception: ' + safe(line))
    summary.extend('**ERROR** ' + safe(e) for e in errors)
    status = 2 if errors else int(unapproved)
    summary.append('\n' + ['Passed', 'Failed: unapproved or expired', 'Failed: incomplete audit'][status])
    text = '\n\n'.join(summary) + '\n'
    (reports / 'summary.md').write_text(text)
    print(text, f'Reports: {reports}')
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', type=Path, default=Path.cwd())
    parser.add_argument('--reports', type=Path, help='new directory; default: temporary directory')
    parser.add_argument('--scanner', type=Path, help='trusted local cargo-audit 0.23.0 executable')
    args = parser.parse_args()
    if args.reports:
        args.reports.mkdir()
    reports = args.reports or Path(tempfile.mkdtemp(prefix='tatami-reports-'))
    project = args.project.resolve()
    with tempfile.TemporaryDirectory(prefix='tatami-audit-') as tmp:
        work = Path(tmp).resolve()
        require(not work.is_relative_to(project), 'temporary directory must be outside the project')
        scanner = Scanner(work, args.scanner.resolve() if args.scanner else None)
        return audit(project, reports, scanner)


if __name__ == '__main__':
    raise SystemExit(main())
