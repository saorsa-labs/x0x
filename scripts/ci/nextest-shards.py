#!/usr/bin/env python3
"""Build the hosted Test Suite once, run it in shards, and prove none was dropped.

  pack SCRATCH ARCHIVE        pack the binaries and custody files; print the test count
  restore ARCHIVE             unpack them to the same absolute paths
  run SCRATCH M N DIR ARGS... run slice M of N in the isolated runtime; write a receipt
  verify DIR N EXPECTED       check the N receipts against the full test count

Tests embed CARGO_MANIFEST_DIR and the custody receipt holds absolute paths,
so a shard must restore every file to the path it was built at.
"""
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('nextest_reuse', HERE / 'nextest-reuse.py')
reuse = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reuse)

ANSI = re.compile(rb'\x1b\[[0-9;]*m')
# An interrupted run prints "45/100 tests run", which must not match.
SUMMARY = re.compile(rb'^\s*Summary \[\s*[\d.]+s\]\s+(\d+) tests? run:')


def selected_tests(listing):
    return sum(case['filter-match']['status'] == 'matches'
               for suite in listing['rust-suites'].values()
               for case in suite['testcases'].values())


def packed_paths(scratch):
    """Every custody input except the tracked Cargo.lock, which checkout provides."""
    lock = (Path.cwd() / 'Cargo.lock').resolve(strict=True)
    paths = {Path(path) for path in reuse.inputs(scratch)} - {lock}
    paths.update([scratch / 'custody.json', scratch / 'lock.sha256'])
    build = json.loads((scratch / 'binaries.json').read_text())['rust-build-meta']
    target = Path(build['target-directory'])
    for out in build['build-script-out-dirs'].values():
        if (target / out).is_dir():
            paths.add(target / out)
    return sorted(str(path) for path in paths)


def pack(scratch, archive):
    count = selected_tests(json.loads((scratch / 'tests.json').read_text()))
    if not count:
        raise RuntimeError('the full test list is empty')
    names = '\0'.join(path.lstrip('/') for path in packed_paths(scratch))
    subprocess.run(['tar', '--zstd', '-C', '/', '-cf', str(archive), '--null', '-T', '-'],
                   input=names.encode(), check=True)
    print(count)


def restore(archive):
    subprocess.run(['tar', '--zstd', '-C', '/', '-xpf', str(archive)], check=True)


def run(scratch, shard, total, receipts, arguments):
    if not 1 <= shard <= total:
        raise RuntimeError(f'no slice {shard} of {total}')
    child = subprocess.Popen(
        [sys.executable, str(HERE / 'isolated-runtime.py'), 'python3', 'scripts/ci/nextest-reuse.py',
         'run', str(scratch), '--partition', f'slice:{shard}/{total}', *arguments],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    count = None
    for line in child.stdout:
        sys.stdout.buffer.write(line)
        sys.stdout.buffer.flush()
        summary = SUMMARY.match(ANSI.sub(b'', line))
        if summary:
            count = int(summary.group(1))
    status = child.wait()
    receipts.mkdir(parents=True, exist_ok=True)
    (receipts / f'shard-{shard}.json').write_text(json.dumps(
        {'shard': shard, 'total': total, 'tests_run': count, 'exit': status}) + '\n')
    if status == 0 and count is None:
        print('::error::nextest passed without a complete Summary line', file=sys.stderr)
        return 1
    return status if status >= 0 else 128 - status


def verify(receipts, total, expected):
    """Return the reasons the shards do not add up to the full run."""
    rows = [json.loads(path.read_text()) for path in sorted(receipts.rglob('shard-*.json'))]
    errors = []
    if expected < 1:
        errors.append(f'the full test count is {expected}')
    if sorted(row['shard'] for row in rows) != list(range(1, total + 1)):
        errors.append(f'need one receipt for each of {total} shards, got {[row["shard"] for row in rows]}')
    for row in rows:
        if row['total'] != total or row['exit'] != 0 or not row['tests_run']:
            errors.append(f'shard receipt is not a pass: {row}')
    ran = sum(row['tests_run'] or 0 for row in rows)
    if ran != expected:
        errors.append(f'the shards ran {ran} tests, the full list has {expected}')
    return errors


def main():
    mode, *args = sys.argv[1:]
    if mode == 'pack' and len(args) == 2:
        pack(Path(args[0]).resolve(strict=True), Path(args[1]))
    elif mode == 'restore' and len(args) == 1:
        restore(Path(args[0]))
    elif mode == 'run' and len(args) >= 4:
        return run(Path(args[0]).resolve(strict=True), int(args[1]), int(args[2]), Path(args[3]), args[4:])
    elif mode == 'verify' and len(args) == 3:
        errors = verify(Path(args[0]), int(args[1]), int(args[2]))
        for error in errors:
            print(f'::error::{error}')
        if errors:
            return 1
        print(f'{args[1]} shards ran all {args[2]} tests')
    else:
        raise SystemExit(__doc__)
    return 0


if __name__ == '__main__':
    sys.exit(main())
