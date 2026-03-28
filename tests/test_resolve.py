"""
Unit tests for action ref resolution.

The expected SHAs are derived from the workflow pinned at:
  coderpatros/action-ref-resolution@7abf86d35cfea7595e907326897c5e7ae91c1f73

The four steps in that workflow exercise the four resolution scenarios we care about:
  1. coderpatros/action-hello-world@v1
     - v1 exists as both a branch and a tag; branch takes priority (runner behaviour)
  2. actions/setup-dotnet@a55eb9ae83b21bfc3efab1938edeffe211c9fb03
     - already a full SHA; returned directly without any API call
  3. coderpatros/action-hello-world@6aa22f48b007348666f676eabda20e9884ed1a7f
     - already a full SHA (clean); returned directly
  4. coderpatros/action-hello-world@6aa22f48b007348666f676eabda20e9884ed1a7f<U+200B>
     - looks like a SHA but has a trailing zero-width space; resolves as a branch
       to a completely different commit
"""

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent / 'scripts'))

from generate_sbom import resolve_actions

# ---------------------------------------------------------------------------
# Workflow uses strings (taken verbatim from the pinned workflow)
# ---------------------------------------------------------------------------

_V1                  = 'coderpatros/action-hello-world@v1'
_PINNED_DOTNET       = 'actions/setup-dotnet@a55eb9ae83b21bfc3efab1938edeffe211c9fb03'
_PINNED_SHA          = 'coderpatros/action-hello-world@6aa22f48b007348666f676eabda20e9884ed1a7f'
_INVISIBLE_CHAR      = 'coderpatros/action-hello-world@6aa22f48b007348666f676eabda20e9884ed1a7f\u200b'

WORKFLOW_USES = [_V1, _PINNED_DOTNET, _PINNED_SHA, _INVISIBLE_CHAR]

# Expected commit SHAs as resolved by the runner (verified against the live API)
EXPECTED_SHAS = {
    _V1:             '7572d81254a78f3f08a2fe53213ba33fbfd8deb8',
    _PINNED_DOTNET:  'a55eb9ae83b21bfc3efab1938edeffe211c9fb03',
    _PINNED_SHA:     '6aa22f48b007348666f676eabda20e9884ed1a7f',
    _INVISIBLE_CHAR: '25dae5e2421790bf276f88f69ae14c9352b77b45',
}

# ---------------------------------------------------------------------------
# Mocked API responses
#
# Keys are the exact URLs that _gh_get receives after URL-encoding.
# Only the endpoints that actually get called are included; SHA refs short-
# circuit before any API call, so setup-dotnet and the clean SHA need no entry.
# ---------------------------------------------------------------------------

_BASE = 'https://api.github.com/repos'

_API = {
    # v1 branch (checked before tags — runner behaviour)
    f'{_BASE}/coderpatros/action-hello-world/git/ref/heads/v1': {
        'ref': 'refs/heads/v1',
        'object': {
            'sha': '7572d81254a78f3f08a2fe53213ba33fbfd8deb8',
            'type': 'commit',
        },
    },
    # The invisible-char ref URL-encodes \u200b → %E2%80%8B
    f'{_BASE}/coderpatros/action-hello-world/git/ref/heads/'
    '6aa22f48b007348666f676eabda20e9884ed1a7f%E2%80%8B': {
        'ref': 'refs/heads/6aa22f48b007348666f676eabda20e9884ed1a7f\u200b',
        'object': {
            'sha': '25dae5e2421790bf276f88f69ae14c9352b77b45',
            'type': 'commit',
        },
    },
}


def _mock_gh_get(url, token):
    return _API.get(url)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestResolution(unittest.TestCase):

    @patch('generate_sbom._gh_get', side_effect=_mock_gh_get)
    def test_all_refs_resolve_to_expected_shas(self, _):
        """All four uses strings resolve to the SHAs the runner would use."""
        results = resolve_actions(WORKFLOW_USES, token='')
        resolved = {r.ref.uses: r.sha for r in results}

        for uses, expected_sha in EXPECTED_SHAS.items():
            with self.subTest(uses=uses):
                self.assertEqual(resolved[uses], expected_sha)

    @patch('generate_sbom._gh_get', side_effect=_mock_gh_get)
    def test_branch_takes_priority_over_tag(self, _):
        """When a branch and tag share a name, the branch SHA is returned."""
        results = resolve_actions([_V1], token='')
        self.assertEqual(results[0].sha, EXPECTED_SHAS[_V1])
        self.assertFalse(results[0].already_pinned)

    def test_already_pinned_sha_needs_no_api_call(self):
        """A full 40-hex SHA is returned immediately without calling the API."""
        with patch('generate_sbom._gh_get', side_effect=AssertionError('unexpected API call')):
            results = resolve_actions([_PINNED_DOTNET, _PINNED_SHA], token='')

        self.assertEqual(results[0].sha, EXPECTED_SHAS[_PINNED_DOTNET])
        self.assertTrue(results[0].already_pinned)
        self.assertEqual(results[1].sha, EXPECTED_SHAS[_PINNED_SHA])
        self.assertTrue(results[1].already_pinned)

    @patch('generate_sbom._gh_get', side_effect=_mock_gh_get)
    def test_invisible_char_ref_resolves_to_branch_not_sha(self, _):
        """A ref with a trailing zero-width space is resolved as a branch name,
        not as the SHA it visually resembles."""
        results = resolve_actions([_INVISIBLE_CHAR], token='')
        r = results[0]

        self.assertEqual(r.sha, EXPECTED_SHAS[_INVISIBLE_CHAR])
        # Must differ from the visually-similar clean SHA
        self.assertNotEqual(r.sha, EXPECTED_SHAS[_PINNED_SHA])
        self.assertTrue(r.ref.has_invisible_chars)
        self.assertFalse(r.already_pinned)


if __name__ == '__main__':
    unittest.main()
