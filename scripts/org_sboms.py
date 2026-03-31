#!/usr/bin/env python3
"""
CLI tool to generate individual CycloneDX SBOMs for every GitHub Actions
workflow file in every repository belonging to a GitHub organisation.

Usage:
  python3 scripts/org_sboms.py <org> [options]

  python3 scripts/org_sboms.py my-org
  python3 scripts/org_sboms.py my-org -o sboms/
  python3 scripts/org_sboms.py my-org --skip-archived -o out/

Options:
  -o, --output DIR       Directory to write SBOMs into (default: current directory).
                         Each repo produces a sub-directory '<owner>/<repo>/', and
                         each workflow 'ci.yml' in that repo produces 'ci.json' inside.
  -t, --token TOKEN      GitHub token (default: $GITHUB_TOKEN)
  --skip-archived        Skip archived repositories (default: include them)
  --skip-forks           Skip forked repositories (default: include them)
  --repo-type TYPE       One of: all, public, private, forks, sources, member
                         (default: all)
"""

from __future__ import annotations

import argparse
import json
import os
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

from generate_sbom import build_sbom, collect_uses_from_workflow, resolve_actions
from repo_sboms import fetch_raw, list_workflow_files, get_default_branch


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
            print('hint: check that the organisation exists and your token has access', file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f'error: request failed for {url}: {e}', file=sys.stderr)
        sys.exit(1)


def list_org_repos(org: str, token: str, repo_type: str = 'all') -> list[dict]:
    """Return all repos for *org*, following pagination."""
    repos: list[dict] = []
    page = 1
    while True:
        url = (
            f'https://api.github.com/orgs/{org}/repos'
            f'?type={repo_type}&per_page=100&page={page}'
        )
        batch = _gh_get(url, token)
        if not isinstance(batch, list):
            print('error: unexpected response listing org repos', file=sys.stderr)
            sys.exit(1)
        if not batch:
            break
        repos.extend(batch)
        if len(batch) < 100:
            break
        page += 1
    return repos


# ---------------------------------------------------------------------------
# Per-repo SBOM generation (mirrors repo_sboms.main logic)
# ---------------------------------------------------------------------------

def process_repo(
    owner: str,
    repo: str,
    token: str,
    out_dir: Path,
    ref: str = '',
) -> int:
    """
    Generate SBOMs for every workflow in *owner*/*repo*.

    Returns the number of SBOMs written.
    """
    resolved_ref = ref or get_default_branch(owner, repo, token)
    print(f'\n  Scanning {owner}/{repo} at ref "{resolved_ref}"', file=sys.stderr)

    try:
        workflow_files = list_workflow_files(owner, repo, resolved_ref, token)
    except SystemExit:
        # list_workflow_files calls sys.exit on 404 — treat as no workflows
        print(f'  warning: could not list workflows for {owner}/{repo}, skipping', file=sys.stderr)
        return 0

    if not workflow_files:
        print(f'  no workflow files found, skipping', file=sys.stderr)
        return 0

    print(f'  Found {len(workflow_files)} workflow file(s)', file=sys.stderr)
    repo_out_dir = out_dir / owner / repo
    repo_out_dir.mkdir(parents=True, exist_ok=True)

    written = 0
    for entry in workflow_files:
        name = entry['name']
        raw_url = entry.get('download_url') or ''
        if not raw_url:
            print(f'    skipping {name} (no download_url)', file=sys.stderr)
            continue

        print(f'    Processing {name} ...', file=sys.stderr)
        content = fetch_raw(raw_url, token)
        try:
            data = yaml.safe_load(content)
        except yaml.YAMLError as e:
            print(f'    warning: could not parse {name}: {e}', file=sys.stderr)
            continue

        if not isinstance(data, dict):
            print(f'    warning: {name} did not parse as a YAML mapping, skipping', file=sys.stderr)
            continue

        uses_strings = collect_uses_from_workflow(data)
        if not uses_strings:
            print(f'    warning: no `uses:` entries found in {name}', file=sys.stderr)

        print(f'    Found {len(uses_strings)} `uses:` reference(s) (before deduplication)', file=sys.stderr)
        print('    Resolving refs to commit SHAs via GitHub API ...', file=sys.stderr)

        actions = resolve_actions(uses_strings, token)
        print(f'    Resolved {len(actions)} unique action component(s)', file=sys.stderr)

        workflow_name = f'{owner}/{repo}/.github/workflows/{name}'
        sbom = build_sbom(actions, workflow_name, run_id='', run_url='')

        stem = Path(name).stem
        out_path = repo_out_dir / f'{stem}.json'
        out_path.write_text(json.dumps(sbom, indent=2) + '\n')
        print(f'    SBOM written to {out_path}', file=sys.stderr)
        written += 1

    return written


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog='org_sboms.py',
        description=(
            'Generate an individual CycloneDX SBOM for each GitHub Actions '
            'workflow in every repository of a GitHub organisation.'
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        'org',
        metavar='ORG',
        help='GitHub organisation name',
    )
    p.add_argument(
        '-o', '--output',
        metavar='DIR',
        default='.',
        help='Directory to write SBOMs into (default: current directory). '
             "Each repo produces '<org>/<repo>/' inside this directory.",
    )
    p.add_argument(
        '-t', '--token',
        metavar='TOKEN',
        default=os.environ.get('GITHUB_TOKEN', ''),
        help='GitHub token for API calls (default: $GITHUB_TOKEN)',
    )
    p.add_argument(
        '--skip-archived',
        action='store_true',
        help='Skip archived repositories',
    )
    p.add_argument(
        '--skip-forks',
        action='store_true',
        help='Skip forked repositories',
    )
    p.add_argument(
        '--repo-type',
        metavar='TYPE',
        default='all',
        choices=['all', 'public', 'private', 'forks', 'sources', 'member'],
        help='Filter repositories by type (default: all)',
    )
    return p


def main() -> None:
    args = build_arg_parser().parse_args()
    org: str = args.org
    token: str = args.token
    out_dir = Path(args.output)

    print(f'Listing repositories for organisation "{org}" ...', file=sys.stderr)
    repos = list_org_repos(org, token, repo_type=args.repo_type)

    if args.skip_archived:
        repos = [r for r in repos if not r.get('archived')]
    if args.skip_forks:
        repos = [r for r in repos if not r.get('fork')]

    if not repos:
        print('No repositories found matching the given filters.', file=sys.stderr)
        return

    print(f'Found {len(repos)} repository(ies) to scan', file=sys.stderr)

    total_sboms = 0
    failed_repos: list[str] = []

    for repo_data in repos:
        full_name: str = repo_data.get('full_name', '')
        owner, _, repo_name = full_name.partition('/')
        if not owner or not repo_name:
            continue

        try:
            written = process_repo(owner, repo_name, token, out_dir)
            total_sboms += written
        except Exception as e:
            print(f'  error processing {full_name}: {e}', file=sys.stderr)
            failed_repos.append(full_name)

    print(f'\nDone. {total_sboms} SBOM(s) written across {len(repos)} repo(s).', file=sys.stderr)
    if failed_repos:
        print(f'Errors encountered in: {", ".join(failed_repos)}', file=sys.stderr)


if __name__ == '__main__':
    main()
