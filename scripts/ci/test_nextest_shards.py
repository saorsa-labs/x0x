#!/usr/bin/env python3
"""Offline controls for the hosted Test Suite shards. No cargo, tar or namespace runs."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('shards', HERE / 'nextest-shards.py')
shards = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(shards)


def listing(*statuses):
    return {'rust-suites': {f'suite-{n}': {'testcases': {
        f'test-{i}': {'ignored': False, 'filter-match': {'status': status}}
        for i, status in enumerate(row)}} for n, row in enumerate(statuses)}}


class Temporary(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()


class Verify(Temporary):
    def receipts(self, *rows):
        for index, (shard, ran, status) in enumerate(rows):
            directory = self.root / f'test-shard-{index}'
            directory.mkdir()
            (directory / f'shard-{shard}.json').write_text(json.dumps(
                {'shard': shard, 'total': 3, 'tests_run': ran, 'exit': status}))
        return shards.verify(self.root, 3, 10)

    def test_complete_shards_pass(self):
        self.assertEqual(self.receipts((1, 4, 0), (2, 3, 0), (3, 3, 0)), [])

    def test_dropped_test_fails(self):
        self.assertIn('ran 9 tests', self.receipts((1, 3, 0), (2, 3, 0), (3, 3, 0))[0])

    def test_missing_shard_fails(self):
        self.assertTrue(self.receipts((1, 5, 0), (2, 5, 0)))

    def test_repeated_shard_with_the_right_sum_fails(self):
        self.assertTrue(self.receipts((1, 4, 0), (1, 3, 0), (3, 3, 0)))

    def test_failed_shard_fails(self):
        self.assertTrue(self.receipts((1, 4, 0), (2, 3, 100), (3, 3, 0)))

    def test_uncounted_shard_fails(self):
        self.assertTrue(self.receipts((1, 7, 0), (2, None, 0), (3, 3, 0)))

    def test_no_receipts_fail_even_with_zero_expected(self):
        self.assertTrue(shards.verify(self.root, 3, 0))


class Run(Temporary):
    def invoke(self, output, status=0):
        class Child:
            stdout = io.BytesIO(output)

            def wait(self):
                return status
        sink = io.TextIOWrapper(io.BytesIO())
        with patch.object(shards.subprocess, 'Popen', return_value=Child()) as popen, \
                patch.object(shards.sys, 'stdout', sink), contextlib.redirect_stderr(io.StringIO()):
            code = shards.run(self.root, 2, 3, self.root / 'out', ['-E', 'all()'])
        self.assertIn('slice:2/3', popen.call_args.args[0])
        self.assertEqual(sink.buffer.getvalue(), output)
        return code, json.loads((self.root / 'out/shard-2.json').read_text())['tests_run']

    def test_coloured_summary_is_counted(self):
        line = b'\x1b[32;1m     Summary\x1b[0m [1477.936s] \x1b[1m3624\x1b[0m tests run: 3624 passed (2 leaky), 252 skipped\n'
        self.assertEqual(self.invoke(line), (0, 3624))

    def test_partial_summary_is_not_a_pass(self):
        self.assertEqual(self.invoke(b'     Summary [   1.0s] 45/100 tests run: 45 passed\n'), (1, None))

    def test_failure_keeps_the_nextest_status(self):
        self.assertEqual(self.invoke(b'     Summary [   1.0s] 9 tests run: 8 passed, 1 failed\n', 100), (100, 9))


class Pack(Temporary):
    def setUp(self):
        super().setUp()
        previous = Path.cwd()
        self.addCleanup(os.chdir, previous)
        os.chdir(self.root)
        self.scratch = self.root / 'scratch'
        (self.root / 'target/build/out').mkdir(parents=True)
        self.scratch.mkdir()
        for name in ('Cargo.lock', 'target/test-binary', 'scratch/cargo.json', 'scratch/custody.json',
                     'scratch/lock.sha256'):
            (self.root / name).write_text(name)
        (self.scratch / 'binaries.json').write_text(json.dumps({
            'rust-binaries': {'x0x': {'binary-path': str(self.root / 'target/test-binary')}},
            'rust-build-meta': {'target-directory': str(self.root / 'target'), 'non-test-binaries': {},
                                'build-script-out-dirs': {'a': 'build/out', 'b': 'build/pruned'}}}))

    def test_binaries_and_custody_are_packed_but_not_the_tracked_lock(self):
        self.assertEqual(shards.packed_paths(self.scratch), sorted(str(self.root / name) for name in (
            'target/test-binary', 'target/build/out', 'scratch/binaries.json', 'scratch/cargo.json',
            'scratch/custody.json', 'scratch/lock.sha256')))

    def test_count_is_the_matching_tests_only(self):
        (self.scratch / 'tests.json').write_text(json.dumps(listing(['matches', 'mismatch'], ['matches'])))
        with patch.object(shards.subprocess, 'run') as tar, contextlib.redirect_stdout(io.StringIO()) as out:
            shards.pack(self.scratch, self.root / 'a.tar.zst')
        self.assertEqual(out.getvalue(), '2\n')
        self.assertNotIn(b'Cargo.lock', tar.call_args.kwargs['input'])

    def test_empty_list_is_refused(self):
        (self.scratch / 'tests.json').write_text(json.dumps(listing(['mismatch'])))
        with self.assertRaisesRegex(RuntimeError, 'empty'):
            shards.pack(self.scratch, self.root / 'a.tar.zst')


class PrepareOnly(Temporary):
    def invoke(self, *runtime):
        """Run the real wrapper with every external command stubbed."""
        bindir, scratch = self.root / 'bin', self.root / 'scratch'
        bindir.mkdir()
        scratch.mkdir()
        for name, body in {'git': '', 'cargo': 'echo {}', 'sha256sum': '',
                           'mktemp': f'echo {scratch}', 'python3': f'echo "$@" >> {self.root}/python'}.items():
            (bindir / name).write_text(f'#!/bin/sh\n{body}\n')
            (bindir / name).chmod(0o755)
        result = subprocess.run(
            ['/bin/bash', str(HERE / 'nextest-isolated.sh'), '--lib', '--', *runtime], cwd=self.root,
            env={'PATH': str(bindir), 'RUNNER_TEMP': str(self.root),
                 'X0X_PREPARED_SCRATCH_FILE': str(self.root / 'prepared')},
            capture_output=True, text=True, timeout=10)
        return result, scratch

    def test_scratch_is_recorded_and_nothing_runs(self):
        result, scratch = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'prepared').read_text(), f'{scratch}\n')
        self.assertEqual((self.root / 'python').read_text(), f'scripts/ci/nextest-reuse.py record {scratch}\n')

    def test_runtime_options_are_refused(self):
        self.assertEqual(self.invoke('--no-fail-fast')[0].returncode, 2)


class Workflow(unittest.TestCase):
    def setUp(self):
        self.text = (HERE.parents[1] / '.github/workflows/ci.yml').read_text()

    def job(self, name):
        return re.search(rf'^  {name}:\n(.*?)(?=^  [\w-]+:\n|\Z)', self.text, re.M | re.S).group(1)

    def test_required_check_needs_every_part(self):
        job = self.job('test')
        self.assertIn('    name: Test Suite\n', job)
        self.assertIn('    if: ${{ always() && !(', job)
        self.assertIn(
            '    needs: [test-build, test-shard, test-workspace-crates, installer-tests]\n',
            job,
        )
        for part in ('test-build', 'test-shard', 'test-workspace-crates', 'installer-tests'):
            self.assertIn('${{ needs.' + part + '.result }}', job)
        self.assertEqual(self.text.count('    name: Test Suite\n'), 1)

    def test_shard_count_and_filter_agree(self):
        shard = self.job('test-shard')
        total = len(re.search(r'shard: \[(.*)\]', shard).group(1).split(','))
        self.assertIn(f'"$SHARD" {total} ', shard)
        self.assertIn(f'"$RUNNER_TEMP/test-shards" {total} ', self.job('test'))
        filters = [re.findall(r'-E (".*")$', job, re.M) for job in (shard, self.job('test-build'))]
        self.assertEqual(filters[0], filters[1])
        self.assertEqual(len(filters[0]), 1)

    def test_only_main_saves_caches(self):
        self.assertNotIn('actions/cache@', self.text)
        for step in re.split(r'^      - ', self.text, flags=re.M):
            if 'actions/cache/save@' in step:
                self.assertIn("if: github.ref == 'refs/heads/main' && ", step)

    def test_workspace_crates_job_partition_and_safety(self):
        build = self.job('test-build')
        ws = self.job('test-workspace-crates')
        self.assertIn('if: *run-unless-member-draft', ws)
        self.assertNotIn('actions/cache/save@', ws)
        self.assertNotIn('actions/cache@', ws)
        self.assertIn('actions/cache/restore@v5', ws)
        self.assertIn('--package x0x --all-features --lib', build)
        self.assertIn('--workspace --exclude x0x --all-features --lib', ws)
        self.assertIn('--no-tests=fail', ws)
        self.assertIn('sudo swapon /x0x-build.swap', ws)
        self.assertIn('toolchain: 1.95.0', ws)
        self.assertIn('tool: nextest@0.9.151', ws)


if __name__ == '__main__':
    unittest.main()
