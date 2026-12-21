# Mosaix check action

A GitHub Action that checks a vault of Markdown notes against the [Mosaix Format](https://mosaixformat.org) at every push. It runs the reference checker, writes the report in the job summary and, on a pull request, in a comment that it keeps up to date.

```yaml
name: Mosaix
on: [push, pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    permissions: { contents: read, pull-requests: write }
    steps:
      - uses: actions/checkout@v4
      - uses: mosaix-format/check-action@v1
        with: { vault: ., exclude: "exports/" }
```

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `vault` | `.` | Path of the vault |
| `exclude` | | Path prefixes to skip, separated by commas |
| `check-rev` | `false` | Also warn when `rev` does not match the body of the note |
| `fail-on-warnings` | `false` | Fail on warnings too; errors always fail |
| `comment` | `true` | Post the report on the pull request. Without `pull-requests: write`, or on a pull request from a fork, the report is only in the job summary |

## Outputs

| Output | Meaning |
|---|---|
| `conformant` | `true` or `false` |
| `errors`, `warnings` | How many were found |
| `report` | Path of the JSON report, outside the vault |

## Without GitHub

The same check runs anywhere with Python 3.10+: `pip install mosaix-format`, then `mosaix check path/to/vault`. The exit code is 0 when the vault is clean, 2 with warnings only, 1 with errors.

## License

MIT, see [LICENSE](LICENSE). `audit_reference.py` and `spec.yaml` are copies of the files published at [mosaixformat.org](https://mosaixformat.org); `spec.yaml` is part of the specification, CC BY-SA 4.0, © 2026 Andrea Fiorino.
