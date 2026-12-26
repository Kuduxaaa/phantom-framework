# Pipelines (CI/CD)

A pipeline can send its security results to Phantom and ask whether a
build may ship. Both use the REST API at `http://127.0.0.1:8000`,
with the [access token](../reference/access.md) when one is set.

## One command

[`ci/phantom_ci.py`](https://github.com/Kuduxaaa/phantom-framework/blob/main/ci/phantom_ci.py)
sends results and checks the policy in one step. It is a single file for
Python 3.9 or newer with nothing to install; copy it into your repository.

```bash
export PHANTOM=https://phantom.example.com PHANTOM_TOKEN=...
python ci/phantom_ci.py results.sarif --target app.example.com --save --fail-on high
```

| Exit code | Meaning |
|---|---|
| 0 | The build may ship |
| 1 | The policy is broken; the findings behind it are listed |
| 2 | The check could not run, which is never a pass |

Add `--fail-on-exploited` to stop on any CVE that CISA lists as exploited. It
needs the CVE library, downloaded once in Settings; without it the check
answers 2.

Without `--save` the results are only previewed and do not count towards the
policy. `--target` names the target of results that name none, such as source
code results. Leave the file out to check the policy alone. The sections below
show the requests behind it.

### Pull requests: new findings only

```bash
python ci/phantom_ci.py --source . --target app.example.com --new-only --fail-on high
```

`--new-only` fails the build only on what its results add to what Phantom
already knows, or on a finding that was resolved and is back. It records
nothing, so a build keeps failing until the code is fixed. Record the results
of the main branch with `--save`; pull requests are compared with those. A
code result of another tool is known by its file and line, so one that moved
to another line counts as new.

`--source` checks the code of a folder: secrets, unsafe use of input in Python
and PHP, and vulnerable libraries ([what is checked](./findings.md#source-code)).
It sends the files Git tracks to your Phantom as a zip of at most 30 MiB.
Together with a results file, both are judged.

## Sending results

Import SARIF 2.1.0 (most scanners write it), Nuclei or ZAP reports, JSON
or CSV into a workspace's findings:

```bash
curl -fsS -X POST "$PHANTOM/api/v1/findings/import" \
  -H "Authorization: Bearer $PHANTOM_TOKEN" -H 'Content-Type: application/json' \
  --data "$(jq -n --rawfile c results.sarif '{format: "sarif", content: $c, dry_run: true}')"
```

With `dry_run: true` (the default) Phantom only previews what it would
record: new findings, duplicates and rows refused because they are out of
the workspace's scope. Approve them by sending the same request with
`dry_run: false`, by hand or in a protected pipeline step. Results for
hosts outside the workspace's scope are always refused, and targets are never
created.

## Asking whether a build may ship

```bash
curl -fsS "$PHANTOM/api/v1/findings/gate?fail_on=high&fail_on_overdue=true" \
  -H "Authorization: Bearer $PHANTOM_TOKEN" | tee gate.json | jq -e .passed
```

The gate fails when:

- a finding was **reopened**: it had been resolved and a retest shows it
  is back (a regression);
- a finding is open at the `fail_on` severity or above (`critical`,
  `high`, `medium`, `low`), when given;
- an open finding names a CVE known to be exploited, when
  `fail_on_exploited=true`;
- a finding is past its remediation date, when `fail_on_overdue=true`.

It never fails on suspected, duplicate, false-positive, won't-fix or
resolved findings, or on findings under an accepted risk. The answer
lists the reasons and the findings behind them:

```json
{
  "passed": false,
  "reasons": ["1 finding(s) reopened"],
  "reopened": [{"id": 41, "title": "Open redirect", "severity": "medium", "status": "reopened"}],
  "blocking": [],
  "exploited": [],
  "overdue": 0
}
```

## GitHub Actions

```yaml
- name: Phantom gate
  env:
    PHANTOM: https://phantom.example.com
    PHANTOM_TOKEN: ${{ secrets.PHANTOM_TOKEN }}
  run: python phantom_ci.py results.sarif --target app.example.com --save --fail-on high
```

Store the token as a repository secret. To be told about changes
instead of asking, use [webhooks](./webhooks.md).
