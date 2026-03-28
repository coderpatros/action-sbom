#!/usr/bin/env python3
"""
Generate a CycloneDX SBOM listing all GitHub Actions used in a workflow,
with action refs resolved to their actual commit SHAs via the GitHub API.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

try:
    import yaml
except ImportError:
    print("::error::PyYAML is not installed. Run: pip install pyyaml")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class ActionRef:
    """A parsed `uses:` string from a workflow or composite action."""
    uses: str          # original string, e.g. "actions/checkout@v4"
    owner: str
    repo: str
    subpath: str       # e.g. "" for root, ".github/workflows/ci.yml" for reusable
    ref: str           # tag, branch, or full SHA as written in the workflow
    is_reusable_workflow: bool = False
    # Set when the raw ref contained invisible/non-ASCII characters.
    # The ref field stores the sanitised value used for API lookups; the
    # original bytes are preserved in uses (the raw `uses:` string).
    has_invisible_chars: bool = False

    @property
    def full_repo(self) -> str:
        return f"{self.owner}/{self.repo}"

    @property
    def repo_url(self) -> str:
        return f"https://github.com/{self.owner}/{self.repo}"


@dataclass
class ResolvedAction:
    ref: ActionRef
    sha: str           # resolved commit SHA (40 hex chars)
    already_pinned: bool  # True when the workflow already used the full SHA


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

SHA_RE = re.compile(r'^[0-9a-f]{40}$', re.IGNORECASE)

# Unicode categories whose characters are invisible or visually ambiguous.
# Cc = control chars, Cf = format chars (includes zero-width spaces, soft hyphens,
# directional overrides, word joiners, etc.)
_INVISIBLE_RE = re.compile(r'[\x00-\x1f\x7f-\x9f\u00ad\u034f\u061c\u115f\u1160'
                            r'\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e'
                            r'\u2060-\u2064\u2066-\u206f\u3164\ufe00-\ufe0f'
                            r'\ufeff\uffa0\ufff0-\uffff]')


def _has_invisible_chars(ref: str) -> bool:
    """
    Return True if the ref contains invisible or non-printable Unicode characters.

    Such characters are a security signal: a ref can be made to look visually
    identical to a pinned SHA while actually naming an attacker-controlled branch.
    The ref must be resolved as-is (as the runner would), not stripped.
    """
    return bool(_INVISIBLE_RE.search(ref))


def parse_uses(uses: str) -> Optional[ActionRef]:
    """
    Parse a `uses:` value into an ActionRef.

    Handled forms:
      owner/repo@ref
      owner/repo/subpath@ref           (action in a subdirectory)
      owner/repo/.github/workflows/f.yml@ref  (reusable workflow)

    Skipped forms (returns None):
      ./local-path                     (local composite action — caller decides)
      docker://image:tag               (Docker action)
      anything without an @
    """
    if not isinstance(uses, str):
        return None
    u = uses.strip()
    if u.startswith('./') or u.startswith('../'):
        return None  # local action
    if u.startswith('docker://'):
        return None  # Docker-based action
    if '@' not in u:
        return None

    path_part, raw_ref = u.split('@', 1)
    parts = path_part.split('/')
    if len(parts) < 2:
        return None

    owner = parts[0]
    repo = parts[1]
    subpath = '/'.join(parts[2:]) if len(parts) > 2 else ''
    is_reusable = '.github/workflows/' in subpath

    return ActionRef(
        uses=u,
        owner=owner,
        repo=repo,
        subpath=subpath,
        ref=raw_ref,
        is_reusable_workflow=is_reusable,
        has_invisible_chars=_has_invisible_chars(raw_ref),
    )


def collect_uses_from_workflow(data: dict) -> list[str]:
    """
    Walk a parsed workflow YAML dict and return every `uses:` value found
    under jobs.<job>.uses (reusable workflows) and jobs.<job>.steps[*].uses.
    """
    results: list[str] = []
    if not isinstance(data, dict):
        return results

    for _job_name, job in (data.get('jobs') or {}).items():
        if not isinstance(job, dict):
            continue
        # Reusable workflow call at the job level
        if 'uses' in job:
            results.append(job['uses'])
        # Regular steps
        for step in (job.get('steps') or []):
            if isinstance(step, dict) and 'uses' in step:
                results.append(step['uses'])

    return results


def collect_uses_from_composite_action(data: dict) -> list[str]:
    """
    Walk a parsed action.yml for a composite action and return every
    `uses:` value found under runs.steps[*].uses.
    """
    results: list[str] = []
    if not isinstance(data, dict):
        return results
    runs = data.get('runs') or {}
    if not isinstance(runs, dict) or runs.get('using') != 'composite':
        return results
    for step in (runs.get('steps') or []):
        if isinstance(step, dict) and 'uses' in step:
            results.append(step['uses'])
    return results


# ---------------------------------------------------------------------------
# GitHub API helpers
# ---------------------------------------------------------------------------

def _gh_get(url: str, token: str) -> Optional[dict]:
    headers = {
        'Accept': 'application/vnd.github.v3+json',
        'User-Agent': 'action-sbom/1.0',
    }
    if token:
        headers['Authorization'] = f'token {token}'
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        if e.code != 404:
            print(f'::warning::GitHub API error {e.code} for {url}')
        return None
    except Exception as e:
        print(f'::warning::Request failed for {url}: {e}')
        return None


def resolve_to_sha(owner: str, repo: str, ref: str, token: str) -> Optional[str]:
    """
    Resolve a ref (tag name, branch name, or SHA) to a full 40-char commit SHA.

    Strategy:
      1. If ref is already a 40-hex SHA, return it.
      2. Try GET /repos/{owner}/{repo}/git/ref/heads/{ref}  (branches take priority,
         matching the runner's behaviour when a branch and tag share the same name, 
         contrary to expected documented behaviour)
      3. Try GET /repos/{owner}/{repo}/git/ref/tags/{ref}
         - if the object is an annotated tag (type == "tag"), dereference it.
      4. Try GET /repos/{owner}/{repo}/commits/{ref}  (handles short SHAs too)
    """
    if SHA_RE.match(ref):
        return ref.lower()

    base = f'https://api.github.com/repos/{owner}/{repo}'
    # URL-encode the ref so non-ASCII characters (e.g. invisible Unicode) are
    # transmitted correctly, matching what the runner passes to GitHub.
    encoded_ref = urllib.parse.quote(ref, safe='')

    for endpoint in (
        f'{base}/git/ref/heads/{encoded_ref}',
        f'{base}/git/ref/tags/{encoded_ref}',
    ):
        data = _gh_get(endpoint, token)
        if data and 'object' in data:
            obj = data['object']
            if obj.get('type') == 'tag':
                # Annotated tag — must dereference to the commit it points to
                tag_data = _gh_get(obj['url'], token)
                if tag_data and 'object' in tag_data:
                    return tag_data['object']['sha']
            elif obj.get('sha'):
                return obj['sha']

    # Last resort: treat as a commit-ish (handles short SHAs, etc.)
    data = _gh_get(f'{base}/commits/{encoded_ref}', token)
    if data and data.get('sha'):
        return data['sha']

    return None


def fetch_action_yml(owner: str, repo: str, ref: str, subpath: str, token: str) -> Optional[dict]:
    """
    Fetch and parse the action.yml (or action.yaml) of a GitHub Action at the
    given ref, optionally under a subdirectory.  Used for transitive resolution.
    """
    base_path = subpath.rstrip('/') + '/' if subpath else ''
    for filename in ('action.yml', 'action.yaml'):
        url = f'https://api.github.com/repos/{owner}/{repo}/contents/{base_path}{filename}?ref={ref}'
        data = _gh_get(url, token)
        if data and data.get('encoding') == 'base64':
            import base64
            try:
                content = base64.b64decode(data['content']).decode('utf-8')
                return yaml.safe_load(content)
            except Exception:
                pass
    return None


# ---------------------------------------------------------------------------
# Resolution pipeline
# ---------------------------------------------------------------------------

def resolve_actions(
    uses_strings: list[str],
    token: str,
    *,
    _visited: Optional[set[str]] = None,
) -> list[ResolvedAction]:
    """
    Parse, deduplicate, and resolve a list of `uses:` strings.
    """
    if _visited is None:
        _visited = set()

    resolved: list[ResolvedAction] = []

    for uses_str in uses_strings:
        ref = parse_uses(uses_str)
        if ref is None:
            continue

        dedup_key = uses_str
        if dedup_key in _visited:
            continue
        _visited.add(dedup_key)

        if ref.has_invisible_chars:
            print(
                f'::warning::Invisible/non-ASCII characters detected in ref '
                f'{ref.ref!r} for "{ref.full_repo}". '
                f'This can disguise a branch reference as a pinned SHA. '
                f'Resolving as-is (as the runner would).'
            )

        print(f'  Resolving {uses_str} ...', flush=True)
        sha = resolve_to_sha(ref.owner, ref.repo, ref.ref, token)
        if sha is None:
            print(f'::warning::Could not resolve SHA for {uses_str}; using ref as-is')
            sha = ref.ref

        already_pinned = SHA_RE.match(ref.ref) is not None
        resolved.append(ResolvedAction(ref=ref, sha=sha, already_pinned=already_pinned))

        if  not ref.is_reusable_workflow:
            action_data = fetch_action_yml(ref.owner, ref.repo, sha, ref.subpath, token)
            if action_data:
                nested_uses = collect_uses_from_composite_action(action_data)
                if nested_uses:
                    print(f'    -> composite action with {len(nested_uses)} nested step(s)')
                    nested = resolve_actions(
                        nested_uses,
                        token,
                        _visited=_visited,
                    )
                    resolved.extend(nested)

    return resolved


# ---------------------------------------------------------------------------
# CycloneDX SBOM generation
# ---------------------------------------------------------------------------

def build_sbom(
    actions: list[ResolvedAction],
    workflow_name: str,
    run_id: str,
    run_url: str,
) -> dict:
    now = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

    components = []
    for action in actions:
        ref = action.ref
        sha = action.sha

        # PURL: use the resolved SHA as the version; preserve original ref as qualifier
        if SHA_RE.match(ref.ref):
            purl = f'pkg:github/{ref.owner}/{ref.repo}@{sha}'
        else:
            purl = f'pkg:github/{ref.owner}/{ref.repo}@{sha}?tag={ref.ref}'

        properties = [
            {'name': 'cdx:github:action:ref', 'value': ref.ref},
            {'name': 'cdx:github:action:uses', 'value': ref.uses},
        ]
        if ref.subpath:
            properties.append({'name': 'cdx:github:action:subpath', 'value': ref.subpath})
        if ref.is_reusable_workflow:
            properties.append({'name': 'cdx:github:action:type', 'value': 'reusable-workflow'})
        if action.already_pinned:
            properties.append({'name': 'cdx:github:action:pinned', 'value': 'true'})
        if ref.has_invisible_chars:
            properties.append({'name': 'cdx:github:action:suspicious-ref', 'value': 'true'})

        components.append({
            'type': 'library',
            'bom-ref': purl,
            'name': ref.full_repo,
            'version': sha,
            'purl': purl,
            'properties': properties,
            'externalReferences': [
                {
                    'type': 'vcs',
                    'url': ref.repo_url,
                    'comment': 'Source repository',
                },
                {
                    'type': 'vcs',
                    'url': f'{ref.repo_url}/tree/{sha}',
                    'comment': 'Resolved commit',
                },
            ],
        })

    sbom: dict = {
        'bomFormat': 'CycloneDX',
        'specVersion': '1.7',
        'serialNumber': f'urn:uuid:{uuid.uuid4()}',
        'version': 1,
        'metadata': {
            'timestamp': now,
            'component': {
                'type': 'application',
                'bom-ref': f'workflow:{workflow_name}',
                'name': workflow_name,
                **(
                    {
                        'version': run_id,
                        'externalReferences': [
                            {
                                'type': 'other',
                                'url': run_url,
                                'comment': 'GitHub Actions workflow run',
                            }
                        ],
                    }
                    if run_url else {}
                ),
            },
        },
        'components': components,
    }

    return sbom


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def detect_workflow_file(workspace: Path) -> Optional[Path]:
    """
    Derive the current workflow file path from GITHUB_WORKFLOW_REF.
    GITHUB_WORKFLOW_REF format: owner/repo/.github/workflows/file.yml@refs/heads/main
    """
    wf_ref = os.environ.get('GITHUB_WORKFLOW_REF', '')
    if not wf_ref:
        return None
    # Strip leading owner/repo prefix and trailing @ref
    match = re.search(r'(?:^[^/]+/[^/]+/)?(\.github/workflows/[^@\s]+)', wf_ref)
    if not match:
        return None
    relative = match.group(1)
    candidate = workspace / relative
    return candidate if candidate.exists() else None


def main() -> None:
    token = os.environ.get('GITHUB_TOKEN', '')
    output_file = Path(os.environ.get('SBOM_OUTPUT_FILE', 'actions-sbom.json'))
    explicit_workflow = os.environ.get('SBOM_WORKFLOW_FILE', '').strip()

    workspace = Path(os.environ.get('GITHUB_WORKSPACE', '.')).resolve()

    # --- locate the workflow file ---
    if explicit_workflow:
        workflow_path = (workspace / explicit_workflow).resolve()
    else:
        workflow_path = detect_workflow_file(workspace)

    if workflow_path and workflow_path.exists():
        workflow_name = str(workflow_path.relative_to(workspace))
        print(f'Scanning workflow: {workflow_name}')
        with open(workflow_path) as fh:
            workflow_data = yaml.safe_load(fh)
        uses_strings = collect_uses_from_workflow(workflow_data or {})
    else:
        if explicit_workflow or os.environ.get('GITHUB_WORKFLOW_REF'):
            print('::warning::Specified workflow file not found; falling back to scanning all workflow files.')
        else:
            print('No workflow file auto-detected; scanning all .github/workflows/ files.')

        workflow_dir = workspace / '.github' / 'workflows'
        workflow_name = '.github/workflows/*'
        uses_strings = []
        if workflow_dir.is_dir():
            for wf in sorted(workflow_dir.glob('*.yml')) + sorted(workflow_dir.glob('*.yaml')):
                with open(wf) as fh:
                    data = yaml.safe_load(fh)
                uses_strings.extend(collect_uses_from_workflow(data or {}))
        else:
            print('::error::.github/workflows/ not found. Has actions/checkout run yet?')
            sys.exit(1)

    if not uses_strings:
        print('::warning::No `uses:` entries found in the scanned workflow(s).')

    print(f'Found {len(uses_strings)} `uses:` reference(s) (before deduplication)')
    print('Resolving refs to commit SHAs via GitHub API ...')

    actions = resolve_actions(uses_strings, token)

    print(f'Resolved {len(actions)} unique action component(s)')

    # --- build SBOM ---
    run_id = os.environ.get('GITHUB_RUN_ID', '')
    server_url = os.environ.get('GITHUB_SERVER_URL', 'https://github.com')
    repository = os.environ.get('GITHUB_REPOSITORY', '')
    run_url = (
        f'{server_url}/{repository}/actions/runs/{run_id}'
        if run_id and repository
        else ''
    )

    sbom = build_sbom(actions, workflow_name, run_id, run_url)

    output_file.parent.mkdir(parents=True, exist_ok=True)
    with open(output_file, 'w') as fh:
        json.dump(sbom, fh, indent=2)
        fh.write('\n')

    print(f'SBOM written to {output_file}')

    # --- set step outputs ---
    github_output = os.environ.get('GITHUB_OUTPUT', '')
    if github_output:
        with open(github_output, 'a') as fh:
            fh.write(f'sbom-path={output_file.resolve()}\n')
            fh.write(f'component-count={len(actions)}\n')


if __name__ == '__main__':
    main()
