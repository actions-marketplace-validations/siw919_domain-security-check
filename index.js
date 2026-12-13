'use strict';
/*
 * Domain Security Check
 *
 * Asks the SecureXcel free API (https://securexcel.com/api) what a domain
 * publishes, and fails the step when an answer is below the bar the workflow
 * set. One HTTPS request per check. The request carries the domain name and
 * nothing else from the repository or the runner.
 *
 * Three results, kept apart on purpose:
 *   pass       the lookup completed and the answer meets the bar
 *   fail       the lookup completed and the answer is below the bar
 *   no-answer  the lookup did not complete, so nothing is claimed either way
 *
 * No dependencies: Node's own fetch, fs and crypto.
 */

const fs = require('node:fs');
const crypto = require('node:crypto');

const API_BASE = 'https://securexcel.com';
const DOCS_URL = 'https://securexcel.com/api';
const REPO_URL = 'https://github.com/siw919/domain-security-check';
const USER_AGENT = `domain-security-check-action/1 (+${REPO_URL})`;
const TITLE = 'Domain Security Check';

// The checks this action can pass or fail, and the page that explains each.
const CHECKS = {
  'dmarc': { label: 'DMARC', tool: '/tools/dmarc-check' },
  'spf': { label: 'SPF', tool: '/tools/spf-check' },
  'mta-sts': { label: 'MTA-STS', tool: '/tools/mta-sts-check' },
  'tls-rpt': { label: 'TLS-RPT', tool: '/tools/tls-rpt-check' },
  'security-txt': { label: 'security.txt', tool: '/tools/security-txt-check' },
  'ssl': { label: 'TLS certificate', tool: '/tools/ssl-checker' },
};
// The API also returns these. They are facts, not something to pass or fail.
const NOT_RUN = ['mx', 'bimi'];

const DEFAULTS = {
  'checks': 'dmarc spf',
  'dmarc-policy': 'quarantine',
  'mta-sts-mode': 'enforce',
  'cert-days': '14',
  'on-no-answer': 'warn',
};
const DMARC_RANK = { none: 0, quarantine: 1, reject: 2 };
const MTA_STS_MODES = ['testing', 'enforce'];
const NO_ANSWER_MODES = ['warn', 'fail', 'ignore'];
const SPF_LOOKUP_LIMIT = 10;      // RFC 7208, section 4.6.4

const MAX_ATTEMPTS = 3;
const REQUEST_TIMEOUT_MS = 45000;
const MAX_WAIT_SECONDS = 60;
const MAX_TEXT = 300;

class ConfigError extends Error {}

// --------------------------------------------------------------------------
// text that came from somewhere else
// --------------------------------------------------------------------------

/*
 * Everything the API returns is printed through this. A DNS record is written
 * by whoever runs the domain, and the runner reads its own commands out of the
 * log ("::error::..." at the start of a line, "##[...]" anywhere in one), so a
 * value is flattened to one line and the second form is broken up.
 */
function text(value, max = MAX_TEXT) {
  if (value === null || value === undefined) return '';
  const flat = String(value)
    .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ')
    .replace(/##\[/g, '# #[')
    .trim();
  return flat.length > max ? `${flat.slice(0, max - 3)}...` : flat;
}

const lower = (value) => text(value, 40).toLowerCase();

function day(value) {
  const s = text(value, 40);
  return /^\d{4}-\d{2}-\d{2}/.test(s) ? s.slice(0, 10) : s;
}

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

// --------------------------------------------------------------------------
// inputs
// --------------------------------------------------------------------------

function readInput(env, name) {
  const raw = env[`INPUT_${name.toUpperCase()}`];
  const value = raw === undefined || raw === null ? '' : String(raw).trim();
  return value || DEFAULTS[name] || '';
}

function parseInputs(env) {
  let domain = readInput(env, 'domain').toLowerCase();
  domain = domain.replace(/^https?:\/\//, '').split('/')[0].replace(/\.$/, '');
  if (!domain) {
    throw new ConfigError('The "domain" input is empty. Give a domain, for example example.com.');
  }
  if (domain.length > 253 || !domain.includes('.') || !/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(domain)) {
    throw new ConfigError(`"${text(domain, 80)}" is not a domain name. Give a public domain such as `
      + 'example.com, and write an internationalized name in its xn-- form.');
  }

  const names = readInput(env, 'checks').toLowerCase().split(/[\s,]+/).filter(Boolean);
  const checks = [];
  for (const name of names) {
    if (name === 'all') {
      checks.push(...Object.keys(CHECKS));
    } else if (NOT_RUN.includes(name)) {
      throw new ConfigError(`"${name}" is not run by this action. The API returns it as a fact, and `
        + `there is nothing in it to pass or fail. Choose from: ${Object.keys(CHECKS).join(', ')}, or all.`);
    } else if (!Object.hasOwn(CHECKS, name)) {
      throw new ConfigError(`Unknown check "${text(name, 40)}". Choose from: `
        + `${Object.keys(CHECKS).join(', ')}, or all.`);
    } else {
      checks.push(name);
    }
  }
  if (!checks.length) {
    throw new ConfigError(`The "checks" input is empty. Choose from: ${Object.keys(CHECKS).join(', ')}, or all.`);
  }

  const dmarcPolicy = readInput(env, 'dmarc-policy').toLowerCase();
  if (!Object.hasOwn(DMARC_RANK, dmarcPolicy)) {
    throw new ConfigError('"dmarc-policy" must be none, quarantine or reject.');
  }
  const mtaStsMode = readInput(env, 'mta-sts-mode').toLowerCase();
  if (!MTA_STS_MODES.includes(mtaStsMode)) {
    throw new ConfigError('"mta-sts-mode" must be testing or enforce.');
  }
  const certDaysRaw = readInput(env, 'cert-days');
  if (!/^\d{1,4}$/.test(certDaysRaw)) {
    throw new ConfigError('"cert-days" must be a whole number of days, for example 14.');
  }
  const onNoAnswer = readInput(env, 'on-no-answer').toLowerCase();
  if (!NO_ANSWER_MODES.includes(onNoAnswer)) {
    throw new ConfigError('"on-no-answer" must be warn, fail or ignore.');
  }
  return {
    domain, checks: [...new Set(checks)], dmarcPolicy, mtaStsMode,
    certDays: Number(certDaysRaw), onNoAnswer,
  };
}

// --------------------------------------------------------------------------
// the rules
// --------------------------------------------------------------------------

const pass = (summary, notes = []) => ({ status: 'pass', summary, notes });
const fail = (summary, notes = []) => ({ status: 'fail', summary, notes });
const noAnswer = (detail) => ({
  status: 'no-answer',
  summary: `No answer: ${text(detail) || 'the lookup did not complete.'}`,
  notes: [],
});

// What the API itself remarked on. Shown, never counted.
function problems(result) {
  if (!Array.isArray(result.problems)) return [];
  return result.problems.slice(0, 5).map((p) => text(p, 160)).filter(Boolean)
    .map((p) => `The API also notes: ${p}.`);
}

function evaluateDmarc(r, opts) {
  if (r.published === false) return fail('No DMARC record is published.');
  const inherited = text(r.inherited_from, 253);
  const p = lower(r.policy);
  const sp = lower(r.subdomain_policy);
  // A record found at the organizational domain governs this name through sp
  // when sp is set, and through p when it is not (RFC 7489, section 6.3).
  const effective = inherited && sp ? sp : p;
  const where = inherited
    ? ` (inherited from ${inherited}${sp ? ', through its sp tag' : ''})`
    : '';
  if (!Object.hasOwn(DMARC_RANK, effective)) {
    return fail(`A DMARC record is published${where} but it has no readable policy.`, problems(r));
  }
  const notes = problems(r);
  if (typeof r.pct === 'number' && r.pct < 100 && effective !== 'none') {
    notes.unshift(`The policy is applied to ${r.pct}% of mail (pct=${r.pct}), not all of it.`);
  }
  if (DMARC_RANK[effective] < DMARC_RANK[opts.dmarcPolicy]) {
    const need = opts.dmarcPolicy === 'reject' ? 'reject' : `${opts.dmarcPolicy} or stronger`;
    return fail(`The DMARC policy is ${effective}${where}; this workflow requires ${need}.`, notes);
  }
  return pass(`The DMARC policy is ${effective}${where}.`, notes);
}

function evaluateSpf(r) {
  if (r.published === false) return fail('No SPF record is published.');
  const notes = problems(r);
  const lookups = typeof r.dns_lookups === 'number' ? r.dns_lookups : null;
  if (lookups !== null && lookups > SPF_LOOKUP_LIMIT) {
    return fail(`The SPF record needs ${lookups} DNS lookups; the limit is ${SPF_LOOKUP_LIMIT}, `
      + 'and past it receivers return a permanent error.', notes);
  }
  const all = text(r.all, 4);
  const cost = lookups === null ? '' : `, ${lookups} of ${SPF_LOOKUP_LIMIT} DNS lookups`;
  if (all === '+') {
    return fail('The SPF record ends in +all (or a bare all), which lets any server send as the domain.', notes);
  }
  if (all === '?') {
    return fail('The SPF record ends in ?all, which gives receivers no instruction for unlisted senders.', notes);
  }
  if (all === '-' || all === '~') {
    return pass(`An SPF record is published and ends in ${all}all${cost}.`, notes);
  }
  if (/(^|\s)redirect=/i.test(text(r.record, 2000))) {
    notes.unshift('The record hands off to another one with redirect=, and this check does not read the '
      + 'ending of that one.');
    return pass(`An SPF record is published and ends in a redirect${cost}.`, notes);
  }
  return fail('The SPF record has no all term, so unlisted senders get a neutral result.', notes);
}

function evaluateMtaSts(r, opts) {
  if (r.published === false) return fail('No MTA-STS record is published.');
  const mode = lower(r.mode);
  const error = text(r.policy_error, 200);
  if (!mode) {
    // The record is there but the policy file was not read. An HTTP status is
    // an answer from the domain's own server; anything else may be the
    // checking side, so it is not held against the domain.
    if (/returned HTTP \d{3}/.test(error)) {
      return fail(`The MTA-STS record is published but ${error}.`);
    }
    if (error) {
      return noAnswer(`the MTA-STS record is published but the policy file could not be fetched (${error}).`);
    }
    return fail('The MTA-STS record is published but its policy file has no readable mode.');
  }
  if (mode === 'enforce') return pass('The MTA-STS policy mode is enforce.');
  if (mode === 'testing') {
    return opts.mtaStsMode === 'testing'
      ? pass('The MTA-STS policy mode is testing.')
      : fail('The MTA-STS policy mode is testing; this workflow requires enforce.');
  }
  if (mode === 'none') return fail('The MTA-STS policy mode is none, which switches MTA-STS off.');
  return fail(`The MTA-STS policy mode is "${mode}", which is not a mode MTA-STS defines.`);
}

function evaluateTlsRpt(r) {
  if (r.published === false) return fail('No TLS-RPT record is published.');
  const to = Array.isArray(r.report_to) ? r.report_to.map((x) => text(x, 120)).filter(Boolean) : [];
  if (!to.length) return fail('The TLS-RPT record is published but names no address for reports (rua).');
  const more = to.length > 3 ? ` and ${to.length - 3} more` : '';
  return pass(`TLS reports go to ${to.slice(0, 3).join(', ')}${more}.`);
}

function evaluateSecurityTxt(r) {
  if (r.published === false) {
    const status = Number.isInteger(r.http_status) ? ` (the well-known address returned HTTP ${r.http_status})` : '';
    return fail(`No security.txt is published${status}.`);
  }
  const url = text(r.url, 200);
  const at = url ? ` at ${url}` : '';
  const expires = day(r.expires);
  if (r.expired === true) return fail(`The security.txt${at} expired on ${expires || 'a date in the past'}.`);
  if (!expires) {
    return pass(`A security.txt is published${at}.`,
      ['No Expires date could be read from the file. RFC 9116 requires one.']);
  }
  return pass(`A security.txt is published${at} and expires on ${expires}.`);
}

function evaluateSsl(r, opts) {
  if (r.trusted === false) {
    return fail("The certificate on port 443 is not trusted by the checking server's trust store.");
  }
  const days = r.days_left;
  if (typeof days !== 'number' || !Number.isFinite(days)) {
    return noAnswer('the certificate was read but its expiry date was not.');
  }
  if (days < 0) return fail(`The certificate on port 443 expired ${plural(-days, 'day')} ago.`);
  if (r.trusted !== true) {
    return noAnswer(`the certificate was read (${plural(days, 'day')} left) but the trust check did not complete.`);
  }
  if (days < opts.certDays) {
    return fail(`The certificate on port 443 has ${plural(days, 'day')} left; this workflow requires at least ${opts.certDays}.`);
  }
  const issuer = text(r.issuer, 80);
  const until = day(r.not_after);
  return pass(`The certificate on port 443 is trusted${issuer ? `, issued by ${issuer}` : ''}, `
    + `with ${plural(days, 'day')} left${until ? ` (expires ${until})` : ''}.`);
}

const RULES = {
  'dmarc': evaluateDmarc, 'spf': evaluateSpf, 'mta-sts': evaluateMtaSts,
  'tls-rpt': evaluateTlsRpt, 'security-txt': evaluateSecurityTxt, 'ssl': evaluateSsl,
};
const HAS_PUBLISHED = ['dmarc', 'spf', 'mta-sts', 'tls-rpt', 'security-txt'];

/* One API result -> { status, summary, notes, record }. */
function evaluate(check, result, opts) {
  if (!result || typeof result !== 'object' || result.answered !== true) {
    return noAnswer(result && typeof result === 'object' ? result.detail : '');
  }
  // "published": false is the API's word that the lookup completed and found
  // nothing. A reply without the field says neither, so neither is claimed.
  if (HAS_PUBLISHED.includes(check) && typeof result.published !== 'boolean') {
    return noAnswer('the API reply did not say whether a record is published.');
  }
  const verdict = RULES[check](result, opts);
  const record = text(result.record);
  return record ? { ...verdict, record } : verdict;
}

// --------------------------------------------------------------------------
// the API
// --------------------------------------------------------------------------

async function fetchCheck(check, domain, deps) {
  const url = `${deps.base}/api/v1/${check}?domain=${encodeURIComponent(domain)}`;
  let last = 'the API gave no reply.';
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt += 1) {
    const again = attempt < MAX_ATTEMPTS;
    let status = 0;
    let body = null;
    let retryAfter = NaN;
    try {
      const response = await deps.fetch(url, {
        headers: { 'User-Agent': USER_AGENT, 'Accept': 'application/json' },
        signal: AbortSignal.timeout(deps.timeoutMs),
      });
      status = response.status;
      retryAfter = Number.parseInt(response.headers.get('retry-after') || '', 10);
      const raw = await response.text();
      try { body = JSON.parse(raw); } catch { body = null; }
    } catch (err) {
      const why = err && err.name === 'TimeoutError'
        ? 'it timed out'
        : text((err && err.cause && err.cause.code) || (err && err.name) || 'network error', 60);
      last = `the API could not be reached (${why}).`;
      if (again) await deps.sleep(attempt * 3);
      continue;
    }

    if (status === 200) {
      if (body && typeof body === 'object' && body.result && typeof body.result === 'object') {
        return { kind: 'ok', result: body.result };
      }
      last = 'the API reply could not be read.';
    } else if (status === 400) {
      // The caller's mistake (an internal name, an IP address): no retry helps.
      return {
        kind: 'bad-input',
        message: text(body && body.error) || 'The API refused the domain (HTTP 400).',
      };
    } else if (status === 429) {
      last = "the API is rate limiting this runner's address (HTTP 429).";
      if (again) {
        const wait = Math.min(Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : 10, MAX_WAIT_SECONDS);
        deps.log(`  ${CHECKS[check].label}: rate limited, waiting ${plural(wait, 'second')} `
          + `(attempt ${attempt} of ${MAX_ATTEMPTS})`);
        await deps.sleep(wait);
      }
      continue;
    } else if (status >= 400 && status < 500) {
      // A refusal will not change on a second try.
      return { kind: 'no-answer', detail: `the API returned HTTP ${status}.` };
    } else {
      last = `the API returned HTTP ${status}.`;
    }
    if (again) await deps.sleep(attempt * 3);
  }
  return { kind: 'no-answer', detail: last };
}

// --------------------------------------------------------------------------
// what the runner reads
// --------------------------------------------------------------------------

const escapeData = (s) => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const escapeProperty = (s) => escapeData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');

function annotate(deps, level, title, message) {
  deps.log(`::${level} title=${escapeProperty(text(title, 120))}::${escapeData(text(message, 600))}`);
}

function setOutput(env, name, value) {
  if (!env.GITHUB_OUTPUT) return;
  const delimiter = `dsc_${crypto.randomUUID()}`;
  fs.appendFileSync(env.GITHUB_OUTPUT, `${name}<<${delimiter}\n${value}\n${delimiter}\n`, 'utf8');
}

const escapeHtml = (s) => String(s)
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

const RESULT_CELL = { 'pass': '&#9989; Pass', 'fail': '&#10060; Fail', 'no-answer': '&#9898; No answer' };

/*
 * One HTML block with no blank line in it, so Markdown is not parsed inside
 * and a record cannot turn into formatting or a link.
 */
function summaryHtml(opts, rows) {
  const lines = [
    `<h3>${TITLE}: ${escapeHtml(opts.domain)}</h3>`,
    '<table>',
    '<tr><th>Check</th><th>Result</th><th>What was found</th></tr>',
  ];
  for (const row of rows) {
    const link = `${API_BASE}${CHECKS[row.check].tool}?q=${encodeURIComponent(opts.domain)}`;
    let found = escapeHtml(row.summary);
    for (const note of row.notes) found += `<br>Note: ${escapeHtml(note)}`;
    if (row.record) found += `<br><code>${escapeHtml(row.record)}</code>`;
    lines.push(`<tr><td><a href="${escapeHtml(link)}">${escapeHtml(CHECKS[row.check].label)}</a></td>`
      + `<td>${RESULT_CELL[row.status]}</td><td>${found}</td></tr>`);
  }
  lines.push('</table>');
  lines.push(`<p>Checked with the <a href="${DOCS_URL}">SecureXcel free API</a>. `
    + 'A check that got no answer is never counted as a pass or as a fail.</p>');
  return `${lines.join('\n')}\n\n`;
}

// --------------------------------------------------------------------------
// the run
// --------------------------------------------------------------------------

const TAG = { 'pass': 'PASS', 'fail': 'FAIL', 'no-answer': '----' };

async function main(env = process.env, overrides = {}) {
  const deps = {
    fetch: globalThis.fetch,
    sleep: (seconds) => new Promise((resolve) => { setTimeout(resolve, seconds * 1000); }),
    log: (line) => { process.stdout.write(`${line}\n`); },
    base: API_BASE,
    timeoutMs: REQUEST_TIMEOUT_MS,
    ...overrides,
  };

  let opts;
  try {
    opts = parseInputs(env);
  } catch (err) {
    if (!(err instanceof ConfigError)) throw err;
    annotate(deps, 'error', TITLE, err.message);
    return 1;
  }

  deps.log(`${TITLE}: ${opts.domain}`);
  deps.log(`Checks: ${opts.checks.join(', ')}. Source: ${DOCS_URL}`);

  const rows = [];
  for (const check of opts.checks) {
    const reply = await fetchCheck(check, opts.domain, deps);
    if (reply.kind === 'bad-input') {
      annotate(deps, 'error', TITLE, `${opts.domain}: ${reply.message}`);
      return 1;
    }
    const verdict = reply.kind === 'ok' ? evaluate(check, reply.result, opts) : noAnswer(reply.detail);
    rows.push({ check, ...verdict });
    deps.log(`  ${TAG[verdict.status]}  ${CHECKS[check].label.padEnd(16)}${verdict.summary}`);
    for (const note of verdict.notes) deps.log(`        note: ${note}`);
  }

  const failed = rows.filter((row) => row.status === 'fail').map((row) => row.check);
  const unanswered = rows.filter((row) => row.status === 'no-answer').map((row) => row.check);
  const result = failed.length ? 'fail' : (unanswered.length ? 'no-answer' : 'pass');

  for (const row of rows) {
    const title = `${CHECKS[row.check].label} for ${opts.domain}`;
    if (row.status === 'fail') {
      annotate(deps, 'error', title, row.summary);
    } else if (row.status === 'no-answer' && opts.onNoAnswer !== 'ignore') {
      annotate(deps, opts.onNoAnswer === 'fail' ? 'error' : 'warning', title, row.summary);
    }
  }

  setOutput(env, 'result', result);
  setOutput(env, 'failed', failed.join(' '));
  setOutput(env, 'unanswered', unanswered.join(' '));
  setOutput(env, 'report', JSON.stringify({
    domain: opts.domain,
    result,
    source: DOCS_URL,
    checks: rows.map(({ check, status, summary, notes }) => ({ check, status, summary, notes })),
  }));
  if (env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(env.GITHUB_STEP_SUMMARY, summaryHtml(opts, rows), 'utf8');
  }

  deps.log(`Result: ${result} (${rows.length - failed.length - unanswered.length} passed, `
    + `${failed.length} failed, ${unanswered.length} without an answer)`);
  return failed.length || (unanswered.length && opts.onNoAnswer === 'fail') ? 1 : 0;
}

if (require.main === module) {
  main().then(
    (code) => { process.exitCode = code; },
    (err) => {
      process.stdout.write(`::error title=${TITLE}::${escapeData(text(err && err.message) || 'Unexpected error.')}\n`);
      process.exitCode = 1;
    },
  );
}

module.exports = {
  CHECKS, DEFAULTS, NOT_RUN, MAX_ATTEMPTS, USER_AGENT, ConfigError,
  text, parseInputs, evaluate, fetchCheck, summaryHtml, main,
};
