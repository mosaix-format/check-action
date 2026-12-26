# Mosaix check action

A GitHub Action that checks a vault of Markdown notes against the [Mosaix Format](https://mosaixformat.org) at every push. It runs the reference checker, writes the report in the job summary and, on a pull request, in a comment that it keeps up to date.

This release carries the reference checker of mosaix-format 2.2.0, for spec 2.2. It checks 1.x and 2.x vaults, each against the version it declares.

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
| `level` | | `full` or `lite`. Empty: the level the vault declares, else `full` (see below) |

## Outputs

| Output | Meaning |
|---|---|
| `conformant` | `true` when no error remains at the level checked, else `false`. At the Lite level `true` means Lite conformant: read `level` or `verdict` too |
| `errors`, `warnings` | How many were found |
| `report` | Path of the JSON report, outside the vault |
| `level` | The level checked, `full` or `lite` |
| `level-from` | Where the level comes from: `declared` (the meta note), `flag` (the `level` input) or `default` |
| `demoted` | Errors of the full level reported as warnings at the Lite level; `0` at the full level |
| `verdict` | `CONFORMANT`, `NOT CONFORMANT`, `LITE CONFORMANT` or `NOT LITE CONFORMANT` |

## The Lite level

A vault on its way to conformance, such as an existing folder of Markdown notes, can declare the Lite level in its meta note (spec 2.2 §10.2):

```yaml
mosaix: "2.2"
mosaix_level: lite
```

The action then checks it at the Lite level without any input. Only a note without frontmatter, a missing, invalid or duplicate `id`, a link that resolves to nothing and a missing meta note stay errors. Every other error of the full level is reported as a warning with its code (the codes that start with E), so the job summary still lists the distance to full conformance. With `fail-on-warnings: 'true'` those warnings fail the step too.

The job summary and the annotations name the level, for example "level lite (declared)", and give the verdict as LITE CONFORMANT or NOT LITE CONFORMANT. A vault that passes is "Mosaix 2.2 Lite conformant", never "Mosaix conformant". When it also passes the full check, the summary says so: remove `mosaix_level` (or the `level: lite` input) to claim Mosaix 2.2 conformant. The Lite claim is for vaults that declare 2.x: a vault that declares 1.x and is checked with `level: lite` passes at that level, but the summary says the claim does not apply.

Set `level: full` to measure a Lite vault against the full level, and `level: lite` to check a vault that does not declare it. A vault without the declaration is checked at the full level, as before. A `mosaix_level` that cannot apply (another value, or a vault that declares 1.x) is a notice in the summary, and the vault is checked at the full level.

## Badge

A vault whose workflow passes at the full level can show the conformance badge:

```markdown
[![Mosaix conformant](https://mosaixformat.org/badge.svg)](https://mosaixformat.org)
```

A vault checked at the Lite level shows the Lite badge instead. Switch to the conformance badge when you remove the declaration.

```markdown
[![Mosaix Lite](https://mosaixformat.org/badge-lite.svg)](https://mosaixformat.org)
```

The badges are not a certification: they say the vault passed the reference checker at the last push.

## Without GitHub

The same check runs anywhere with Python 3.10+: `pip install mosaix-format`, then `mosaix check path/to/vault` (add `--level=full` or `--level=lite` to override the declared level). The exit code is 0 when the vault is clean, 2 with warnings only, 1 with errors.

## License

MIT, see [LICENSE](LICENSE). `audit_reference.py` and `spec.yaml` are copies of the files published at [mosaixformat.org](https://mosaixformat.org); `spec.yaml` is part of the specification, CC BY-SA 4.0, © 2026 Andrea Fiorino.
