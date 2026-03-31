#!/usr/bin/env python3
"""
CLI tool to generate individual CycloneDX SBOMs for every GitHub Actions
workflow file in a repository.

Usage:
  python3 scripts/repo_sboms.py <owner/repo> [options]
  python3 scripts/repo_sboms.py https://github.com/owner/repo [options]

  python3 scripts/repo_sboms.py actions/runner
  python3 scripts/repo_sboms.py octocat/Hello-World -o sboms/
  python3 scripts/repo_sboms.py https://github.com/actions/toolkit --ref main -o out/

Options:
  -o, --output DIR    Directory to write SBOMs into (default: current directory).
                      Each workflow 'ci.yml' produces 'ci.json' in that directory.
  -t, --token TOKEN   GitHub token (default: $GITHUB_TOKEN)
  --ref REF           Branch/tag/SHA to scan (default: repo default branch)

The script discovers all .yml/.yaml files under .github/workflows/ via the
GitHub API and produces one CycloneDX SBOM per workflow file.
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
# Argument / repo parsing
# ---------------------------------------------------------------------------

_GITHUB_URL_RE = re.compile(
    r'^https://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+?)(?:\.git)?(?:/.*)?$'
)
_OWNER_REPO_RE = re.compile(r'^(?P<owner>[^/]+)/(?P<repo>[^/]+)$')


def parse_repo_arg(arg: str) -> tuple[str, str]:
    """Return (owner, repo) from 'owner/repo' or a GitHub URL."""
    m = _GITHUB_URL_RE.match(arg)
    if m:
        return m.group('owner'), m.group('repo')
    m = _OWNER_REPO_RE.match(arg)
    if m:
        return m.group('owner'), m.group('repo')
    print(
        f"error: could not parse repo argument '{arg}'.\n"
        "Expected 'owner/repo' or 'https://github.com/owner/repo'.",
        file=sys.stderr,
    )
    sys.exit(1)


# ---------------------------------------------------------------------------
# GitHub API helpers
# ---------------------------------------------------------------------------

def _gh_get(url: str, token: str) -> object:
    headers = {
        'Accept': 'application/vnd.github.v3+json',
        'User-Agent': 'action-sbom/1.0',
    }
    if token:
        headers['Authorization'] = f'token {token}'
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        print(f'error: GitHub API returned HTTP {e.code} for {url}', file=sys.stderr)
        if e.code == 401:
            print('hint: provide a GitHub token with --token or $GITHUB_TOKEN', file=sys.stderr)
        elif e.code == 404:
            print('hint: check that the repo exists and that .github/workflows/ is present', file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f'error: request failed for {url}: {e}', file=sys.stderr)
        sys.exit(1)


def get_default_branch(owner: str, repo: str, token: str) -> str:
    data = _gh_get(f'https://api.github.com/repos/{owner}/{repo}', token)
    return data.get('default_branch', 'main')  # type: ignore[union-attr]


def list_workflow_files(owner: str, repo: str, ref: str, token: str) -> list[dict]:
    """
    Return a list of GitHub Contents API objects for .yml/.yaml files under
    .github/workflows/ at the given ref.
    """
    url = f'https://api.github.com/repos/{owner}/{repo}/contents/.github/workflows?ref={ref}'
    entries = _gh_get(url, token)
    if not isinstance(entries, list):
        print('error: unexpected response listing .github/workflows/', file=sys.stderr)
        sys.exit(1)
    return [
        e for e in entries
        if isinstance(e, dict)
        and e.get('type') == 'file'
        and e.get('name', '').endswith(('.yml', '.yaml'))
    ]


def fetch_raw(url: str, token: str) -> str:
    headers = {'User-Agent': 'action-sbom/1.0'}
    if token:
        headers['Authorization'] = f'token {token}'
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.read().decode('utf-8')
    except urllib.error.HTTPError as e:
        print(f'error: HTTP {e.code} fetching {url}', file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f'error: could not fetch {url}: {e}', file=sys.stderr)
        sys.exit(1)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog='repo_sboms.py',
        description='Generate an individual CycloneDX SBOM for each GitHub Actions workflow in a repo.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        'repo',
        metavar='REPO',
        help="Repository as 'owner/repo' or a GitHub URL",
    )
    p.add_argument(
        '-o', '--output',
        metavar='DIR',
        default='.',
        help='Directory to write SBOMs into (default: current directory). '
             "Each workflow 'ci.yml' produces 'ci.json' in this directory.",
    )
    p.add_argument(
        '-t', '--token',
        metavar='TOKEN',
        default=os.environ.get('GITHUB_TOKEN', ''),
        help='GitHub token for API calls (default: $GITHUB_TOKEN)',
    )
    p.add_argument(
        '--ref',
        metavar='REF',
        default='',
        help='Branch, tag, or SHA to scan (default: repo default branch)',
    )
    return p


def main() -> None:
    args = build_arg_parser().parse_args()
    owner, repo = parse_repo_arg(args.repo)
    token: str = args.token
    out_dir = Path(args.output)

    ref = args.ref or get_default_branch(owner, repo, token)
    print(f'Scanning {owner}/{repo} at ref "{ref}"', file=sys.stderr)

    workflow_files = list_workflow_files(owner, repo, ref, token)
    if not workflow_files:
        print('warning: no workflow files found under .github/workflows/', file=sys.stderr)
        return

    print(f'Found {len(workflow_files)} workflow file(s)', file=sys.stderr)
    out_dir.mkdir(parents=True, exist_ok=True)

    for entry in workflow_files:
        name = entry['name']
        raw_url = entry.get('download_url') or ''
        if not raw_url:
            print(f'  skipping {name} (no download_url)', file=sys.stderr)
            continue

        print(f'\nProcessing {name} ...', file=sys.stderr)
        content = fetch_raw(raw_url, token)
        try:
            data = yaml.safe_load(content)
        except yaml.YAMLError as e:
            print(f'  warning: could not parse {name}: {e}', file=sys.stderr)
            continue

        if not isinstance(data, dict):
            print(f'  warning: {name} did not parse as a YAML mapping, skipping', file=sys.stderr)
            continue

        uses_strings = collect_uses_from_workflow(data)
        if not uses_strings:
            print(f'  warning: no `uses:` entries found in {name}', file=sys.stderr)

        print(f'  Found {len(uses_strings)} `uses:` reference(s) (before deduplication)', file=sys.stderr)
        print('  Resolving refs to commit SHAs via GitHub API ...', file=sys.stderr)

        actions = resolve_actions(uses_strings, token)
        print(f'  Resolved {len(actions)} unique action component(s)', file=sys.stderr)

        workflow_name = f'{owner}/{repo}/.github/workflows/{name}'
        sbom = build_sbom(actions, workflow_name, run_id='', run_url='')

        stem = Path(name).stem
        out_path = out_dir / f'{stem}.json'
        out_path.write_text(json.dumps(sbom, indent=2) + '\n')
        print(f'  SBOM written to {out_path}', file=sys.stderr)


if __name__ == '__main__':
    main()
