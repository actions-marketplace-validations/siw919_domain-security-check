# Domain Security Check

A GitHub Action that asks what a domain publishes for email and web security, and fails the
workflow when the answer is below the bar you set.

It checks the DMARC policy, SPF, MTA-STS, TLS-RPT, security.txt and the TLS certificate on
port 443. The lookups are done by the [SecureXcel free API](https://securexcel.com/api).
There is no API key, no sign-up and nothing to install.

```yaml
- uses: siw919/domain-security-check@v1
  with:
    domain: example.com
    checks: dmarc spf ssl
```

## Why run it

These records sit in DNS and on a web server, outside the repository, and they change without
a pull request:

- A DMARC policy is loosened from `reject` to `none` to debug one sender, and stays that way.
- A new mail service is added to SPF and pushes it past ten DNS lookups, so SPF stops working.
- A certificate or a security.txt file passes its expiry date.

Run this on a schedule and the workflow fails on the day the answer changes.

## A weekly check

```yaml
name: Domain security

on:
  schedule:
    - cron: '17 6 * * 1'   # Mondays at 06:17 UTC
  workflow_dispatch:

permissions: {}

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: siw919/domain-security-check@v1
        with:
          domain: example.com
          checks: all
          dmarc-policy: reject
          cert-days: 21
```

The action needs no token and no permissions, so `permissions: {}` is enough. GitHub pauses
scheduled workflows in a public repository after 60 days without activity in it.

## Inputs

| Input | Default | What it does |
|---|---|---|
| `domain` | (required) | The domain to check, for example `example.com`. One domain per step. |
| `checks` | `dmarc spf` | The checks to run, separated by spaces or commas: `dmarc`, `spf`, `mta-sts`, `tls-rpt`, `security-txt`, `ssl`. Or `all`. |
| `dmarc-policy` | `quarantine` | The weakest DMARC policy that passes: `none`, `quarantine` or `reject`. |
| `mta-sts-mode` | `enforce` | The weakest MTA-STS mode that passes: `testing` or `enforce`. |
| `cert-days` | `14` | The fewest days the certificate on port 443 may have left. |
| `on-no-answer` | `warn` | What to do when a check gets no answer: `warn`, `fail` or `ignore`. |

## What passes

| Check | Passes when |
|---|---|
| `dmarc` | A DMARC record is published and its policy is at least `dmarc-policy`. For a subdomain that inherits its record, the parent's `sp` tag is the policy when it is set. A `pct` below 100 is noted and does not fail the check. |
| `spf` | An SPF record is published, it needs ten DNS lookups or fewer, and it ends in `-all` or `~all`. A record that ends in `+all`, in `?all` or with no `all` term fails. A record that ends in `redirect=` passes with a note, because the record it points to is not read. |
| `mta-sts` | An MTA-STS record is published and its policy file gives a mode of at least `mta-sts-mode`. A policy file that the domain's server answers with an HTTP error fails. |
| `tls-rpt` | A TLS-RPT record is published and names at least one address for reports. |
| `security-txt` | A security.txt file is published and has not passed its `Expires` date. A file with no readable `Expires` date passes with a note. |
| `ssl` | The certificate on port 443 is trusted, has not expired, and has at least `cert-days` days left. |

The API also returns MX and BIMI records. Those are facts about a domain, with nothing in them
to pass or fail, so this action does not run them.

## No answer is not a fail, and not a pass

A DNS lookup can time out. A server can be slow. The API can be busy. When a check did not
complete, the result is `no-answer`, and the action says so in those words. It never reports a
timeout as a missing record, and it never reports it as a pass.

By default a check with no answer raises a warning and the step still succeeds, so a busy API
does not break your build. Set `on-no-answer: fail` when a run that could not check should
stop the workflow, and `on-no-answer: ignore` to drop the warning. Whatever you choose, the
`result` output still reads `no-answer`.

The same care applies inside two checks. An MTA-STS policy file that could not be fetched at
all is `no-answer`, because the fault may be on the checking side. A certificate that was read
but whose trust check did not complete is `no-answer`, not "trusted".

## Outputs

| Output | Value |
|---|---|
| `result` | `pass`, `fail` or `no-answer`. It is `fail` when any check failed, `no-answer` when none failed and at least one got no answer, and `pass` otherwise. |
| `failed` | The checks that failed, separated by spaces. Empty when none did. |
| `unanswered` | The checks that got no answer, separated by spaces. |
| `report` | Every check with its result and what was found, as JSON. |

The step also writes a table to the job summary, with the record that was read and a link to
the page that explains each check.

```yaml
- id: domain
  uses: siw919/domain-security-check@v1
  continue-on-error: true
  with:
    domain: example.com
    checks: all

- if: steps.domain.outputs.result == 'fail'
  run: echo "Failed checks are ${{ steps.domain.outputs.failed }}"
```

## Several domains

Use a matrix, one domain per job:

```yaml
jobs:
  check:
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        domain: [example.com, example.org, example.net]
    steps:
      - uses: siw919/domain-security-check@v1
        with:
          domain: ${{ matrix.domain }}
```

## What is sent, and to whom

Each check is one HTTPS request to `securexcel.com/api/v1/<check>?domain=<your domain>`. The
domain name is the only thing from your workflow in it. No token, no code and no secret is
read or sent, and the action has no dependencies that could do so: it is one file,
[index.js](index.js), that uses only what Node provides.

The lookups themselves are made by SecureXcel's server, not by the runner: public DNS queries
and, for `mta-sts`, `security-txt` and `ssl`, one fetch or TLS handshake to the domain. The
site's [privacy notice](https://securexcel.com/privacy) says what its server logs keep.

## Limits

- The API gives each address a budget of about sixty simple checks a minute. `mta-sts`,
  `security-txt` and `ssl` cost four each. All six checks for one domain fit inside it.
- When the API answers HTTP 429 the action waits as long as the `Retry-After` header says,
  60 seconds at most, and tries again. After three tries the check is `no-answer`.
- Results are cached by the API for ten minutes, so a DNS change can take that long to show.
- Check domains you run or are responsible for. The API is not for scanning other people's
  domains in bulk.

## Versions

`@v1` follows the latest 1.x release. To hold a workflow to one exact version, use the full
commit SHA of a release in place of `v1`.

## Related

- [Status badges](https://securexcel.com/badges) for a README, drawn from the same checks.
- [The API](https://securexcel.com/api) and its [OpenAPI description](https://securexcel.com/api/openapi.json).
- [dmarc-report-parser](https://github.com/siw919/dmarc-report-parser), a command-line reader for DMARC aggregate reports.

## Development

```bash
node --test
```

The tests need Node 20 or later and nothing else. They run against a local stand-in for the
API, so they make no outside requests. The workflow in `.github/workflows/test.yml` also runs
the action against the live API on Linux, Windows and macOS runners.

## License

MIT. See [LICENSE](LICENSE).
