"""Offline fake scanner and sparse index. No real vulnerable dependencies."""

import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import dependency_audit as audit

ROOT, PROTOCOL, WIRE = audit.LOCKS
USAGE = b'feature graph A'
FINDING = {
    'package': {'name': 'fixture', 'version': '1.0.0', 'source': audit.REGISTRY},
    'advisory': {'id': 'RUSTSEC-2099-0001', 'package': 'fixture'},
    'versions': {'patched': ['>=1.0.1']},
}


def report(*items, status=None, warning=False):
    data = {
        'database': {'advisory-count': 1, 'last-commit': None},
        'lockfile': {'dependency-count': 1},
        'settings': {'target_arch': [], 'target_os': [], 'severity': None, 'ignore': [],
                     'informational_warnings': ['unmaintained', 'unsound', 'notice']},
        'vulnerabilities': {'count': len(items), 'list': items, 'found': bool(items)},
        'warnings': {'notice': [FINDING]} if warning else {},
    }
    return subprocess.CompletedProcess([], int(bool(items)) if status is None else status,
                                       json.dumps(data).encode(), b'')


class AuditTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.project = Path(tmp.name).resolve()
        self.reports = self.project / 'reports'
        self.reports.mkdir()
        self.policy = self.project / 'trusted.json'
        self.policy.write_text('[]')
        self.tracked = list(audit.LOCKS)
        self.checked = []
        self.responses = {}
        self.usage = USAGE
        for name in self.tracked:
            self.lock(name)

    def lock(self, name):
        path = self.project / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text('[[package]]\nname="fixture"\nversion="1.0.0"\n'
                        f'source="{audit.REGISTRY}"\n')

    def git(self, root, *args):
        if args[0] == 'rev-parse':
            return b'b' * 40
        if args[0] == 'diff':
            return b''
        if '--stage' in args:
            return self.usage
        return '\0'.join(self.tracked).encode()

    def scan(self, path):
        name = str(path.relative_to(self.project))
        self.checked.append(name)
        return self.responses.get(name, report())

    def approve(self, **changes):
        entry = dict(lockfile=ROOT, id='RUSTSEC-2099-0001', crate='fixture', version='1.0.0',
                     source=audit.REGISTRY, expires='2099-01-01T00:00:00Z', owner='tester',
                     evidence='fixture', rationale='demo', remediation='upgrade',
                     review_sha256=audit.review_digest(USAGE, FINDING))
        self.policy.write_text(json.dumps([{**entry, **changes}]))

    def check(self, expected, *, offline=False, yanked=False):
        with (patch.object(audit, 'git', self.git),
              patch.object(audit, 'index_entry', return_value={'1.0.0': yanked}),
              patch.object(audit, 'Scanner', autospec=True) as scanner,
              contextlib.redirect_stdout(io.StringIO())):
            scanner.refresh.return_value = scanner.revision.return_value = 'a' * 40
            if offline:
                scanner.refresh.side_effect = OSError('no database')
            scanner.scan.side_effect = self.scan
            result = audit.audit(self.project, self.reports, scanner, self.policy)
            scanner.refresh.assert_called_once()
        text = (self.reports / 'summary.md').read_text()
        self.assertEqual(result, expected, text)
        return text

    def test_clean_and_warnings(self):
        self.responses[WIRE] = report(warning=True)
        text = self.check(0, yanked=True)
        self.assertIn('1 advisory warnings', text)
        self.assertIn('Yank warning', text)
        self.assertEqual(self.checked, self.tracked)

    def test_only_trusted_exact_approval_counts(self):
        self.responses[ROOT] = report(FINDING)
        self.approve()
        self.assertIn('remaining', self.check(0))
        self.responses[PROTOCOL] = report(FINDING)
        self.assertIn('UNAPPROVED', self.check(1))
        self.responses.clear()
        self.assertIn('obsolete', self.check(0))

    def test_expiry_changed_tuple_use_and_advisory(self):
        self.responses[ROOT] = report(FINDING)
        for change in [dict(expires='2000-01-01T00:00:00Z'), dict(version='1.0.1'),
                       dict(source='elsewhere'), dict(id='RUSTSEC-2099-0002'), dict(crate='other')]:
            self.approve(**change)
            self.check(1)
        self.approve()
        self.usage = b'new use'
        self.check(1)
        self.usage = USAGE
        self.responses[ROOT] = report({**FINDING, 'versions': {'patched': ['>=2']}})
        self.check(1)

    def test_unexpected_tracked_lock_is_scanned_but_requires_review(self):
        self.tracked.append('new/Cargo.lock')
        self.lock(self.tracked[-1])
        self.assertIn('unexpected tracked lock', self.check(2))
        self.assertEqual(self.checked, self.tracked)

    def test_candidate_policy_cannot_approve_its_own_findings(self):
        self.approve()
        self.policy.rename(self.project / 'audit-exceptions.json')
        self.policy.write_text('[]')
        self.responses[ROOT] = report(FINDING)
        self.assertIn('UNAPPROVED', self.check(1))

    def test_missing_lock_or_symlink_does_not_hide_other_locks(self):
        path = self.project / ROOT
        path.unlink()
        for _ in range(2):
            self.checked.clear()
            self.check(2)
            self.assertEqual(self.checked, [PROTOCOL, WIRE])
            if not path.is_symlink():
                path.symlink_to(self.project / WIRE)

    def test_invalid_or_failed_first_scan_keeps_other_reports(self):
        for bad in [report(status=1), report(status=42), report(FINDING, status=0),
                    subprocess.CompletedProcess([], 0, b'', b''),
                    subprocess.CompletedProcess([], 0, b'{}', b'')]:
            self.checked.clear()
            self.responses[ROOT] = bad
            self.responses[PROTOCOL] = report(FINDING)
            text = self.check(2)
            self.assertEqual(self.checked, self.tracked)
            self.assertIn('INCOMPLETE', text)
            self.assertIn('UNAPPROVED', text)
            self.assertEqual((self.reports / '2.json').read_bytes(), report().stdout)

    def test_filtered_inconsistent_or_erroring_scanner_cannot_pass(self):
        for section, field, value in [('settings', 'target_os', ['linux']),
                                      ('settings', 'informational_warnings', []),
                                      ('database', 'last-commit', 'c' * 40),
                                      ('lockfile', 'dependency-count', 2),
                                      ('vulnerabilities', 'count', 1)]:
            with self.subTest(field=field):
                response = report()
                data = json.loads(response.stdout)
                data[section][field] = value
                response.stdout = json.dumps(data).encode()
                self.responses[ROOT] = response
                self.check(2)
        self.responses[ROOT] = report()
        self.responses[ROOT].stderr = b'error: lookup failed'
        self.assertIn('errors on stderr', self.check(2))

    def test_failed_refresh_and_incomplete_index(self):
        self.approve()
        text = self.check(2, offline=True)
        self.assertIn('no database', text)
        self.assertIn('not confirmed', text)
        self.assertFalse(self.checked)
        self.assertIn('incomplete yank lookup', self.check(2, yanked=None))
        self.assertEqual(self.checked, self.tracked)
