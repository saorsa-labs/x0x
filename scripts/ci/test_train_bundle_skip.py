#!/usr/bin/env python3
"""Pin the draft member-PR skip in the PR workflows (docs/release-train.md).

Hosted jobs run on `train/*` bundle PRs, on every non-draft PR, on fork PRs
and on pushes. A job may skip only a PR that meets all four terms of
RUN_UNLESS_MEMBER_DRAFT: the PR is a draft, its head branch is not `train/*`,
its head repository is this repository, and its author is in the
bundle-author list. GitHub refuses to merge a draft, and the workflows also
trigger on `ready_for_review`, so a skipped run can never be the result a merge
reads. Each workflow defines the condition once as the YAML anchor
`&run-unless-member-draft` and every other job uses `*run-unless-member-draft`;
a workflow with one job writes the condition in place (an unused anchor is an
actionlint error). The `Test Suite` job in ci.yml adds `always()` to the same
condition, because it must fail when a shard fails.

The check reads workflow text only. It needs no YAML library and starts nothing.
"""

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / '.github' / 'workflows'
FILES = (
    'ci.yml', 'build.yml', 'integration.yml', 'security.yml',
    'release-custody-check.yml', 'python-client-example.yml',
    'adr-governance.yml',
)

# The bundle-author list. Change it here and in the seven anchors together.
BUNDLE_AUTHORS = '["dirvine"]'
RUN_UNLESS_MEMBER_DRAFT = (
    "${{ !(github.event_name == 'pull_request'"
    " && github.event.pull_request.draft"
    " && !startsWith(github.head_ref, 'train/')"
    " && github.event.pull_request.head.repo.full_name == github.repository"
    " && contains(fromJSON('" + BUNDLE_AUTHORS + "'), github.event.pull_request.user.login)) }}"
)
ANCHOR = '    if: &run-unless-member-draft ' + RUN_UNLESS_MEMBER_DRAFT
ALIAS = '    if: *run-unless-member-draft'
PLAIN = '    if: ' + RUN_UNLESS_MEMBER_DRAFT
# The required `Test Suite` job must run, and fail, when a part it needs did
# not succeed. It still skips the drafts that skip its parts.
AGGREGATE = PLAIN.replace('${{ ', '${{ always() && ', 1)
AGGREGATE_JOBS = {('ci.yml', 'test')}

# Jobs that never run on a pull request keep their own condition.
OTHER_CONDITIONS = {
    ('build.yml', 'build-matrix'): "github.event_name != 'pull_request'",
    ('integration.yml', 'integration-timing'): "github.event_name == 'schedule'",
    ('integration.yml', 'soak'): "github.event_name == 'schedule'",
}

PR_TYPES = '    types: [opened, synchronize, reopened, ready_for_review]'

REQUIRED_TERMS = (
    'github.event.pull_request.draft',
    "!startsWith(github.head_ref, 'train/')",
    'github.event.pull_request.head.repo.full_name == github.repository',
    'github.event.pull_request.user.login',
)


def jobs(text):
    """Map job id to the job's text, from the top-level `jobs:` key."""
    body = text[text.index('\njobs:\n') + len('\njobs:\n'):]
    parts = re.split(r'^  ([\w-]+):\n', body, flags=re.MULTILINE)
    return dict(zip(parts[1::2], parts[2::2]))


def violations(name, text):
    found = []
    for line in text.splitlines():
        if line.lstrip().startswith('#') or 'train/' not in line:
            continue
        if line not in (ANCHOR, PLAIN, AGGREGATE):
            found.append(f'{name}: member-draft skip differs from the pinned condition: {line.strip()}')
    if not re.search(r'^  pull_request:\n' + re.escape(PR_TYPES) + r'\n', text, flags=re.MULTILINE):
        found.append(f'{name}: pull_request must list ready_for_review: {PR_TYPES.strip()}')
    lines = text.splitlines()
    if lines.count(ANCHOR) != (1 if ALIAS in lines else 0):
        found.append(f'{name}: needs one &run-unless-member-draft anchor exactly when a job uses the alias')
    for job, body in jobs(text).items():
        conditions = [line for line in body.splitlines() if line.startswith('    if:')]
        other = OTHER_CONDITIONS.get((name, job))
        if other is not None:
            if conditions != ['    if: ' + other]:
                found.append(f'{name}: {job} must keep `if: {other}`')
        elif (name, job) in AGGREGATE_JOBS:
            if conditions != [AGGREGATE]:
                found.append(f'{name}: {job} must carry always() and the run-unless-member-draft condition')
        elif conditions not in ([ANCHOR], [ALIAS], [PLAIN]):
            found.append(f'{name}: {job} lacks the run-unless-member-draft condition')
    return found


def workflow_violations():
    found = []
    for name in FILES:
        found.extend(violations(name, (WORKFLOWS / name).read_text()))
    return found


class TrainBundleSkip(unittest.TestCase):
    def test_pinned_condition_has_all_four_terms(self):
        for term in REQUIRED_TERMS:
            self.assertIn(term, RUN_UNLESS_MEMBER_DRAFT)
        self.assertTrue(RUN_UNLESS_MEMBER_DRAFT.startswith("${{ !(github.event_name == 'pull_request' && "))

    def test_workflows_carry_the_pinned_condition(self):
        self.assertEqual(workflow_violations(), [])

    def test_weakened_or_missing_conditions_fail(self):
        text = (WORKFLOWS / 'ci.yml').read_text()
        same_repo = ' && github.event.pull_request.head.repo.full_name == github.repository'
        author = " && contains(fromJSON('" + BUNDLE_AUTHORS + "'), github.event.pull_request.user.login)"
        broken = {
            'no draft term': text.replace(' && github.event.pull_request.draft', '', 1),
            'train branch skipped again': text.replace("!startsWith(github.head_ref, 'train/')", "startsWith(github.head_ref, 'train/')", 1),
            'no ready_for_review trigger': text.replace(PR_TYPES + '\n', '', 1),
            'no same-repo term': text.replace(same_repo, '', 1),
            'no author term': text.replace(author, '', 1),
            'other author': text.replace('"dirvine"', '"dirvine", "someone"', 1),
            'branch name only': text.replace(ALIAS, "    if: ${{ startsWith(github.head_ref, 'train/') }}", 1),
            'job without condition': text.replace(ALIAS + '\n', '', 1),
            'aggregate without always()': text.replace(AGGREGATE, ALIAS, 1),
            'aggregate without draft skip': text.replace(AGGREGATE, '    if: always()', 1),
            'always() on another job': text.replace(ALIAS, AGGREGATE, 1),
            'second anchor': text.replace(ALIAS, ANCHOR, 1),
        }
        for label, tampered in broken.items():
            with self.subTest(label):
                self.assertNotEqual(tampered, text)
                self.assertTrue(violations('ci.yml', tampered))


if __name__ == '__main__':
    sys.exit(unittest.main())
