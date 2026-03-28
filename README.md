# action-sbom

A GitHub Action that generates a [CycloneDX](https://cyclonedx.org/) SBOM listing every GitHub Action used in your workflow, with each ref resolved to the exact commit SHA the runner would execute.

## How it works

At the end of your workflow, this action reads the workflow file, parses every `uses:` entry, and calls the GitHub API to resolve tags and branch names to their actual commit SHAs - matching the resolution order used by the runner (branches take priority over tags when both exist for the same name contrary to documented behaviour). The result is written as a CycloneDX JSON file.

Each component in the SBOM includes:

- The resolved commit SHA as the version
- A [PURL](https://github.com/package-url/purl-spec) (`pkg:github/owner/repo@<sha>`)
- The original ref as written in the workflow (`cdx:github:action:ref`)
- A `cdx:github:action:suspicious-ref: true` property when the ref contains invisible or non-printable Unicode characters (a known supply-chain attack vector)

## Usage

### Basic - add to any workflow

Add this as the last step in any job. The action auto-detects the current workflow file via `GITHUB_WORKFLOW_REF`.

```yaml
steps:
  - uses: actions/checkout@v4

  - name: Run tests
    run: npm test

  - name: Generate Actions SBOM
    uses: coderpatros/action-sbom@v1
```

### Upload the SBOM as a workflow artifact

```yaml
steps:
  - uses: actions/checkout@v4

  - name: Run tests
    run: npm test

  - name: Generate Actions SBOM
    id: sbom
    uses: coderpatros/action-sbom@v1
    with:
      output-file: actions-sbom.json

  - name: Upload SBOM artifact
    uses: actions/upload-artifact@v4
    with:
      name: actions-sbom
      path: ${{ steps.sbom.outputs.sbom-path }}
```

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `output-file` | No | `actions-sbom.json` | Path to write the SBOM JSON file |
| `github-token` | No | `${{ github.token }}` | Token used to resolve action refs via the GitHub API |
| `workflow-file` | No | *(auto-detected)* | Workflow file to scan, relative to the repo root. Auto-detected from `GITHUB_WORKFLOW_REF` when omitted. |

## Outputs

| Output | Description |
|---|---|
| `sbom-path` | Absolute path to the generated SBOM file |
| `component-count` | Number of action components included in the SBOM |

## Local usage

A standalone CLI script is included for generating an SBOM from any workflow URL without needing to run a GitHub Actions workflow.

```sh
# Print SBOM to stdout
python3 scripts/sbom.py https://github.com/owner/repo/blob/main/.github/workflows/ci.yml

# Write to a file
python3 scripts/sbom.py https://github.com/owner/repo/blob/main/.github/workflows/ci.yml \
  -o sbom.json

# Pass a token to avoid rate limiting on public repos or to access private repos
python3 scripts/sbom.py https://github.com/owner/repo/blob/main/.github/workflows/ci.yml \
  --token "$GITHUB_TOKEN" \
  -o sbom.json
```

Both GitHub blob URLs (`github.com/.../blob/...`) and raw content URLs (`raw.githubusercontent.com/...`) are accepted.

## Security notes

**Invisible Unicode characters in refs** - the action detects refs that contain invisible or non-printable Unicode characters (for example a zero-width space appended to what looks like a SHA). These refs are resolved as-is against the GitHub API, because that is what the runner does - but the affected component is flagged with `cdx:github:action:suspicious-ref: true` in the SBOM and a warning annotation is emitted in the workflow log. An invisible-char ref can make a branch reference look visually identical to a pinned SHA, allowing an attacker-controlled branch to be silently executed.

**Branch/tag priority** - when a branch and a tag share the same name, the runner resolves the branch. This action matches that behaviour.
