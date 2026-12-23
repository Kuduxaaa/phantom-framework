# Executive summary

The **Summary** tab of the Overview holds the figures someone
who reads the outcome needs, computed from the workspace's records each time
you open it. **Download** saves it as a short Markdown status document.

## What it shows

| Figure | How it is counted |
|---|---|
| Risk score | open findings weighted by severity: critical 10, high 6, medium 3, low 1 |
| Open by severity | findings that are not resolved, duplicate, false positive, won't fix or still suspected |
| Overdue | open findings past their remediation date without a risk acceptance in force |
| Risk accepted | open findings under an acceptance in force |
| Resolved | resolved findings out of resolved and open ones |
| Median to fix | median days from a finding's creation to its resolution |
| Tested in 30 days | targets scanned in the last 30 days, out of all targets |
| Never tested | targets never scanned |
| Trend | findings opened and resolved per week, the last twelve weeks |
| Scope | included and excluded scope rules |

Duplicates and false positives count nowhere. Nothing is estimated: a
figure with no data shows a dash.

## The download

`GET /api/v1/vaults/{id}/executive-summary/export` returns the same
figures as Markdown, with the weekly trend as a table, for a status email
or a ticket. `GET /api/v1/vaults/{id}/executive-summary` returns them as
JSON.
