#!/usr/bin/env python3
"""
CLI tool to generate a CycloneDX SBOM from a GitHub Actions workflow URL.

Usage:
  python3 scripts/sbom.py <workflow-url> [options]

  python3 scripts/sbom.py https://github.com/org/repo/blob/main/.github/workflows/ci.yml
  python3 scripts/sbom.py https://github.com/org/repo/blob/main/.github/workflows/ci.yml -o sbom.json
  python3 scripts/sbom.py https://raw.githubusercontent.com/org/repo/main/.github/workflows/ci.yml

Accepted URL forms:
  - GitHub blob:  https://github.com/owner/repo/blob/<ref>/.github/workflows/file.yml
  - Raw content:  https://raw.githubusercontent.com/owner/repo/<ref>/.github/workflows/file.yml
  - Any other URL that serves YAML directly

The GitHub token is read from --token / GITHUB_TOKEN and is used to resolve
action refs to commit SHAs. Public repos work without a token, but you will
hit rate limits quickly.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

# Allow running from the repo root or from inside scripts/
sys.path.insert(0, str(Path(__file__).parent))

try:
    import yaml
except ImportError:
    print("error: PyYAML is not installed. Run: pip install pyyaml", file=sys.stderr)
    sys.exit(1)

from generate_sbom import (
    build_sbom,
    collect_uses_from_workflow,
    resolve_actions,
)


# ---------------------------------------------------------------------------
# URL helpers
# ---------------------------------------------------------------------------

BLOB_RE = re.compile(
    r'^https://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/blob/(?P<ref>[^/]+)/(?P<path>.+)$'
)


def to_raw_url(url: str) -> tuple[str, str]:
    """
    Normalise a GitHub URL to a raw content URL and extract a human-readable
    workflow name.

    Returns (raw_url, workflow_name).
    """
    m = BLOB_RE.match(url)
    if m:
        owner = m.group('owner')
        repo = m.group('repo')
        ref = m.group('ref')
        path = m.group('path')
        raw = f'https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}'
        return raw, f'{owner}/{repo}/{path}'

    # raw.githubusercontent.com — already usable
    raw_re = re.compile(
        r'^https://raw\.githubusercontent\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/(?P<ref>[^/]+)/(?P<path>.+)$'
    )
    m = raw_re.match(url)
    if m:
        owner = m.group('owner')
        repo = m.group('repo')
        path = m.group('path')
        return url, f'{owner}/{repo}/{path}'

    # Unknown URL — use as-is; derive name from the last path segment
    last = url.rstrip('/').rsplit('/', 1)[-1]
    return url, last


def fetch_url(url: str, token: str) -> str:
    """Fetch text content from a URL, optionally authenticating with a GitHub token."""
    headers = {'User-Agent': 'action-sbom/1.0'}
    if token and 'github' in url:
        headers['Authorization'] = f'token {token}'
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.read().decode('utf-8')
    except urllib.error.HTTPError as e:
        print(f'error: HTTP {e.code} fetching {url}', file=sys.stderr)
        if e.code == 401:
            print('hint: provide a GitHub token with --token or $GITHUB_TOKEN', file=sys.stderr)
        elif e.code == 404:
            print('hint: check the URL — the file or ref may not exist', file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f'error: could not fetch {url}: {e}', file=sys.stderr)
        sys.exit(1)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog='sbom.py',
        description='Generate a CycloneDX SBOM from a GitHub Actions workflow URL.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split('Usage:')[0].strip(),
    )
    p.add_argument(
        'url',
        metavar='WORKFLOW_URL',
        help='URL of the workflow file (GitHub blob or raw URL)',
    )
    p.add_argument(
        '-o', '--output',
        metavar='FILE',
        default='-',
        help='Output file path. Use "-" (default) to print to stdout.',
    )
    p.add_argument(
        '-t', '--token',
        metavar='TOKEN',
        default=os.environ.get('GITHUB_TOKEN', ''),
        help='GitHub token for API calls (default: $GITHUB_TOKEN)',
    )
    return p


def main() -> None:
    args = build_arg_parser().parse_args()

    raw_url, workflow_name = to_raw_url(args.url)

    print(f'Fetching {workflow_name} ...', file=sys.stderr)
    content = fetch_url(raw_url, args.token)

    try:
        workflow_data = yaml.safe_load(content)
    except yaml.YAMLError as e:
        print(f'error: could not parse workflow YAML: {e}', file=sys.stderr)
        sys.exit(1)

    if not isinstance(workflow_data, dict):
        print('error: workflow file did not parse as a YAML mapping', file=sys.stderr)
        sys.exit(1)

    uses_strings = collect_uses_from_workflow(workflow_data)
    if not uses_strings:
        print('warning: no `uses:` entries found in the workflow', file=sys.stderr)

    print(f'Found {len(uses_strings)} `uses:` reference(s) (before deduplication)', file=sys.stderr)
    print('Resolving refs to commit SHAs via GitHub API ...', file=sys.stderr)

    actions = resolve_actions(uses_strings, args.token)

    print(f'Resolved {len(actions)} unique action component(s)', file=sys.stderr)

    sbom = build_sbom(actions, workflow_name, run_id='', run_url='')

    output = json.dumps(sbom, indent=2) + '\n'

    if args.output == '-':
        sys.stdout.write(output)
    else:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output)
        print(f'SBOM written to {out_path}', file=sys.stderr)


if __name__ == '__main__':
    main()
