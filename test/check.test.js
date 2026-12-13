'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const action = require('../index.js');

const OPTS = { domain: 'example.com', dmarcPolicy: 'quarantine', mtaStsMode: 'enforce', certDays: 14, onNoAnswer: 'warn' };
const ev = (check, result, extra = {}) => action.evaluate(check, result, { ...OPTS, ...extra });

// --------------------------------------------------------------------------
// the overclaim rule: no answer is never a pass and never a fail
// --------------------------------------------------------------------------

test('an unanswered lookup is "no-answer" for every check', () => {
  for (const check of Object.keys(action.CHECKS)) {
    const verdict = ev(check, { answered: false, detail: 'The DNS lookup did not complete.' });
    assert.equal(verdict.status, 'no-answer', check);
    assert.match(verdict.summary, /^No answer: The DNS lookup did not complete\./, check);
  }
});

test('a reply that is missing, empty or malformed is "no-answer", not a failure', () => {
  for (const check of Object.keys(action.CHECKS)) {
    for (const result of [null, undefined, 'yes', 7, {}, { answered: 'true' }, { published: false }]) {
      assert.equal(ev(check, result).status, 'no-answer', `${check} ${JSON.stringify(result)}`);
    }
  }
});

test('answered without a "published" field claims nothing', () => {
  for (const check of ['dmarc', 'spf', 'mta-sts', 'tls-rpt', 'security-txt']) {
    assert.equal(ev(check, { answered: true }).status, 'no-answer', check);
    assert.equal(ev(check, { answered: true, published: 'no' }).status, 'no-answer', check);
  }
});

// --------------------------------------------------------------------------
// DMARC
// --------------------------------------------------------------------------

const dmarc = (extra) => ({ answered: true, published: true, policy: 'reject', pct: 100, problems: [], ...extra });

test('dmarc: a missing record fails', () => {
  const verdict = ev('dmarc', { answered: true, published: false });
  assert.equal(verdict.status, 'fail');
  assert.equal(verdict.summary, 'No DMARC record is published.');
});

test('dmarc: the policy is held to the bar the workflow set', () => {
  const table = [
    // policy, bar, expected
    ['none', 'none', 'pass'], ['quarantine', 'none', 'pass'], ['reject', 'none', 'pass'],
    ['none', 'quarantine', 'fail'], ['quarantine', 'quarantine', 'pass'], ['reject', 'quarantine', 'pass'],
    ['none', 'reject', 'fail'], ['quarantine', 'reject', 'fail'], ['reject', 'reject', 'pass'],
  ];
  for (const [policy, bar, expected] of table) {
    assert.equal(ev('dmarc', dmarc({ policy }), { dmarcPolicy: bar }).status, expected, `${policy} vs ${bar}`);
  }
});

test('dmarc: the failure says what was found and what was required', () => {
  assert.equal(ev('dmarc', dmarc({ policy: 'none' })).summary,
    'The DMARC policy is none; this workflow requires quarantine or stronger.');
  assert.equal(ev('dmarc', dmarc({ policy: 'quarantine' }), { dmarcPolicy: 'reject' }).summary,
    'The DMARC policy is quarantine; this workflow requires reject.');
});

test('dmarc: an inherited record is judged by sp when the parent sets one', () => {
  const inherited = dmarc({ inherited_from: 'example.com', policy: 'reject', subdomain_policy: 'none' });
  const verdict = ev('dmarc', inherited);
  assert.equal(verdict.status, 'fail');
  assert.match(verdict.summary, /policy is none \(inherited from example\.com, through its sp tag\)/);
  // Without sp the parent's p applies.
  const plain = ev('dmarc', dmarc({ inherited_from: 'example.com', policy: 'reject', subdomain_policy: null }));
  assert.equal(plain.status, 'pass');
  assert.match(plain.summary, /policy is reject \(inherited from example\.com\)/);
});

test('dmarc: sp does not govern the name that publishes the record itself', () => {
  const own = dmarc({ inherited_from: null, policy: 'reject', subdomain_policy: 'none' });
  assert.equal(ev('dmarc', own).status, 'pass');
});

test('dmarc: an unreadable policy fails, and a partial pct is noted without failing', () => {
  assert.equal(ev('dmarc', dmarc({ policy: null })).status, 'fail');
  assert.equal(ev('dmarc', dmarc({ policy: 'banana' })).status, 'fail');
  const partial = ev('dmarc', dmarc({ policy: 'quarantine', pct: 25 }));
  assert.equal(partial.status, 'pass');
  assert.deepEqual(partial.notes, ['The policy is applied to 25% of mail (pct=25), not all of it.']);
});

test('dmarc: what the API remarks on is shown and never changes the result', () => {
  const verdict = ev('dmarc', dmarc({ problems: ['Aggregate reports are not collected'] }));
  assert.equal(verdict.status, 'pass');
  assert.deepEqual(verdict.notes, ['The API also notes: Aggregate reports are not collected.']);
});

// --------------------------------------------------------------------------
// SPF
// --------------------------------------------------------------------------

const spf = (extra) => ({ answered: true, published: true, record: 'v=spf1 -all', all: '-', dns_lookups: 0, problems: [], ...extra });

test('spf: the ending decides', () => {
  assert.equal(ev('spf', { answered: true, published: false }).status, 'fail');
  assert.equal(ev('spf', spf({ all: '-' })).status, 'pass');
  assert.equal(ev('spf', spf({ all: '~' })).status, 'pass');
  const open = ev('spf', spf({ all: '+' }));
  assert.equal(open.status, 'fail');
  assert.match(open.summary, /ends in \+all \(or a bare all\), which lets any server send/);
  const neutral = ev('spf', spf({ all: '?' }));
  assert.equal(neutral.status, 'fail');
  assert.match(neutral.summary, /ends in \?all, which gives receivers no instruction/);
  const unfinished = ev('spf', spf({ all: null, record: 'v=spf1 include:_spf.example.net' }));
  assert.equal(unfinished.status, 'fail');
  assert.match(unfinished.summary, /has no all term/);
  assert.equal(ev('spf', spf({ all: '~', dns_lookups: 3 })).summary,
    'An SPF record is published and ends in ~all, 3 of 10 DNS lookups.');
});

test('spf: a redirect passes with a note that its target was not read', () => {
  const verdict = ev('spf', spf({ all: null, record: 'v=spf1 redirect=_spf.example.net', dns_lookups: 2 }));
  assert.equal(verdict.status, 'pass');
  assert.equal(verdict.summary, 'An SPF record is published and ends in a redirect, 2 of 10 DNS lookups.');
  assert.match(verdict.notes[0], /does not read the ending of that one/);
});

test('spf: more than ten DNS lookups fails, ten does not', () => {
  assert.equal(ev('spf', spf({ dns_lookups: 10 })).status, 'pass');
  const over = ev('spf', spf({ dns_lookups: 11 }));
  assert.equal(over.status, 'fail');
  assert.match(over.summary, /needs 11 DNS lookups; the limit is 10/);
});

// --------------------------------------------------------------------------
// MTA-STS
// --------------------------------------------------------------------------

const sts = (extra) => ({ answered: true, published: true, record: 'v=STSv1; id=1', mode: 'enforce', policy_error: null, ...extra });

test('mta-sts: mode against the bar', () => {
  assert.equal(ev('mta-sts', { answered: true, published: false }).status, 'fail');
  assert.equal(ev('mta-sts', sts()).status, 'pass');
  assert.equal(ev('mta-sts', sts({ mode: 'testing' })).status, 'fail');
  assert.equal(ev('mta-sts', sts({ mode: 'testing' }), { mtaStsMode: 'testing' }).status, 'pass');
  assert.equal(ev('mta-sts', sts({ mode: 'enforce' }), { mtaStsMode: 'testing' }).status, 'pass');
  assert.equal(ev('mta-sts', sts({ mode: 'none' }), { mtaStsMode: 'testing' }).status, 'fail');
  assert.equal(ev('mta-sts', sts({ mode: 'sideways' })).status, 'fail');
});

test('mta-sts: a policy file the server refused fails; one that could not be fetched is no answer', () => {
  const refused = ev('mta-sts', sts({ mode: null, policy_error: 'the policy file returned HTTP 404' }));
  assert.equal(refused.status, 'fail');
  assert.equal(refused.summary, 'The MTA-STS record is published but the policy file returned HTTP 404.');
  const unreachable = ev('mta-sts', sts({ mode: null, policy_error: 'timed out' }));
  assert.equal(unreachable.status, 'no-answer');
  assert.match(unreachable.summary, /could not be fetched \(timed out\)/);
  assert.equal(ev('mta-sts', sts({ mode: null })).status, 'fail');
});

// --------------------------------------------------------------------------
// TLS-RPT, security.txt, certificate
// --------------------------------------------------------------------------

test('tls-rpt: published with somewhere to send reports', () => {
  assert.equal(ev('tls-rpt', { answered: true, published: false }).status, 'fail');
  assert.equal(ev('tls-rpt', { answered: true, published: true, report_to: [] }).status, 'fail');
  const ok = ev('tls-rpt', { answered: true, published: true, report_to: ['mailto:tls@example.com'] });
  assert.equal(ok.status, 'pass');
  assert.equal(ok.summary, 'TLS reports go to mailto:tls@example.com.');
});

test('security-txt: published and not expired', () => {
  const missing = ev('security-txt', { answered: true, published: false, http_status: 404 });
  assert.equal(missing.status, 'fail');
  assert.equal(missing.summary, 'No security.txt is published (the well-known address returned HTTP 404).');
  const base = { answered: true, published: true, url: 'https://example.com/.well-known/security.txt' };
  const current = ev('security-txt', { ...base, expires: '2030-04-01T00:00:00+00:00', expired: false });
  assert.equal(current.status, 'pass');
  assert.match(current.summary, /expires on 2030-04-01\.$/);
  const expired = ev('security-txt', { ...base, expires: '2025-01-01T00:00:00+00:00', expired: true });
  assert.equal(expired.status, 'fail');
  assert.match(expired.summary, /expired on 2025-01-01\.$/);
  const undated = ev('security-txt', { ...base, expires: null, expired: false });
  assert.equal(undated.status, 'pass');
  assert.match(undated.notes[0], /No Expires date could be read/);
});

const cert = (extra) => ({ answered: true, trusted: true, issuer: "Let's Encrypt", not_after: '2027-02-18T17:58:33+00:00', days_left: 67, ...extra });

test('ssl: trust, expiry and the days bar', () => {
  assert.equal(ev('ssl', cert()).status, 'pass');
  assert.equal(ev('ssl', cert()).summary,
    "The certificate on port 443 is trusted, issued by Let's Encrypt, with 67 days left (expires 2027-02-18).");
  assert.equal(ev('ssl', cert({ trusted: false })).status, 'fail');
  assert.equal(ev('ssl', cert({ days_left: -1 })).status, 'fail');
  assert.equal(ev('ssl', cert({ days_left: -1 })).summary, 'The certificate on port 443 expired 1 day ago.');
  assert.equal(ev('ssl', cert({ days_left: 13 })).status, 'fail');
  assert.equal(ev('ssl', cert({ days_left: 14 })).status, 'pass');
  assert.equal(ev('ssl', cert({ days_left: 29 }), { certDays: 30 }).status, 'fail');
  assert.equal(ev('ssl', cert({ days_left: 0 }), { certDays: 0 }).status, 'pass');
});

test('ssl: trust that was not established is no answer, never "trusted"', () => {
  for (const trusted of [null, undefined, 'yes']) {
    const verdict = ev('ssl', cert({ trusted }));
    assert.equal(verdict.status, 'no-answer');
    assert.match(verdict.summary, /trust check did not complete/);
  }
  assert.equal(ev('ssl', cert({ days_left: null })).status, 'no-answer');
});

// --------------------------------------------------------------------------
// inputs
// --------------------------------------------------------------------------

const inputs = (map) => Object.fromEntries(Object.entries(map).map(([k, v]) => [`INPUT_${k.toUpperCase()}`, v]));

test('inputs: defaults, tidying and the "all" shorthand', () => {
  const opts = action.parseInputs(inputs({ domain: ' HTTPS://Example.COM/path ' }));
  assert.deepEqual(opts, { domain: 'example.com', checks: ['dmarc', 'spf'], dmarcPolicy: 'quarantine',
    mtaStsMode: 'enforce', certDays: 14, onNoAnswer: 'warn' });
  assert.deepEqual(action.parseInputs(inputs({ domain: 'example.com', checks: 'all' })).checks,
    Object.keys(action.CHECKS));
  assert.deepEqual(action.parseInputs(inputs({ domain: 'example.com', checks: 'SSL, dmarc\n ssl' })).checks,
    ['ssl', 'dmarc']);
});

test('inputs: mistakes are refused with a sentence that says what to write', () => {
  const bad = [
    [{}, /"domain" input is empty/],
    [{ domain: 'localhost' }, /is not a domain name/],
    [{ domain: 'exa mple.com' }, /is not a domain name/],
    [{ domain: 'example.com', checks: 'dmarc, dkim' }, /Unknown check "dkim"/],
    [{ domain: 'example.com', checks: 'mx' }, /"mx" is not run by this action/],
    [{ domain: 'example.com', checks: ' , ' }, /"checks" input is empty/],
    [{ domain: 'example.com', 'dmarc-policy': 'strict' }, /"dmarc-policy" must be/],
    [{ domain: 'example.com', 'mta-sts-mode': 'none' }, /"mta-sts-mode" must be/],
    [{ domain: 'example.com', 'cert-days': '-3' }, /"cert-days" must be/],
    [{ domain: 'example.com', 'cert-days': '1.5' }, /"cert-days" must be/],
    [{ domain: 'example.com', 'on-no-answer': 'pass' }, /"on-no-answer" must be/],
  ];
  for (const [map, message] of bad) {
    assert.throws(() => action.parseInputs(inputs(map)), (err) => err instanceof action.ConfigError && message.test(err.message),
      JSON.stringify(map));
  }
});

// --------------------------------------------------------------------------
// the documents say what the code does
// --------------------------------------------------------------------------

const root = path.join(__dirname, '..');
const read = (name) => fs.readFileSync(path.join(root, name), 'utf8');

function yamlInputs() {
  const yml = read('action.yml');
  const block = yml.slice(yml.indexOf('\ninputs:') + 1, yml.indexOf('\noutputs:'));
  const found = {};
  let current = null;
  for (const line of block.split('\n')) {
    const name = /^  ([a-z-]+):\s*$/.exec(line);
    const def = /^    default: '([^']*)'\s*$/.exec(line);
    if (name) {
      current = name[1];
      found[current] = null;
    } else if (def && current) {
      found[current] = def[1];
    }
  }
  return found;
}

test('action.yml declares exactly the inputs the code reads, with the same defaults', () => {
  const declared = yamlInputs();
  assert.deepEqual(Object.keys(declared).sort(), ['domain', ...Object.keys(action.DEFAULTS)].sort());
  for (const [name, value] of Object.entries(action.DEFAULTS)) assert.equal(declared[name], value, name);
  assert.equal(declared.domain, null);
  assert.match(read('action.yml'), /using: 'node24'\n  main: 'index\.js'/);
});

test('action.yml declares the outputs the run writes', () => {
  const yml = read('action.yml');
  const block = yml.slice(yml.indexOf('\noutputs:'), yml.indexOf('\nruns:'));
  const declared = [...block.matchAll(/\n  ([a-z-]+):\n/g)].map((m) => m[1]).sort();
  assert.deepEqual(declared, ['failed', 'report', 'result', 'unanswered']);
});

test('the README lists every input, every default and every check', () => {
  const readme = read('README.md');
  for (const [name, value] of Object.entries({ domain: null, ...action.DEFAULTS })) {
    const row = new RegExp(`\\| \`${name}\` \\|[^\\n]*`).exec(readme);
    assert.ok(row, `README has no row for the ${name} input`);
    if (value !== null) assert.ok(row[0].includes(`\`${value}\``), `README row for ${name} does not show its default ${value}`);
  }
  for (const check of Object.keys(action.CHECKS)) {
    assert.ok(new RegExp(`\\| \`${check}\` \\|`).test(readme), `README has no rule for the ${check} check`);
  }
  assert.ok(!/[\u2013\u2014]/.test(readme), 'README uses a dash character');
});

// --------------------------------------------------------------------------
// the API client and a whole run, against a local stand-in for the API
// --------------------------------------------------------------------------

function stub(handler) {
  return new Promise((resolve) => {
    const seen = [];
    const server = http.createServer((req, res) => {
      seen.push({ url: req.url, agent: req.headers['user-agent'] });
      handler(req, res, seen.length);
    });
    server.listen(0, '127.0.0.1', () => {
      resolve({ base: `http://127.0.0.1:${server.address().port}`, seen, close: () => new Promise((r) => { server.close(r); }) });
    });
  });
}

const json = (res, status, body, headers = {}) => {
  res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
};

function harness(base) {
  const lines = [];
  const slept = [];
  return { lines, slept, deps: { base, timeoutMs: 2000, log: (line) => lines.push(line), sleep: async (s) => { slept.push(s); } } };
}

test('client: asks one URL per check, names itself, and returns the result', async () => {
  const api = await stub((req, res) => json(res, 200, { domain: 'example.com', result: { answered: true, published: false } }));
  const h = harness(api.base);
  const reply = await action.fetchCheck('mta-sts', 'example.com', { fetch, ...h.deps });
  await api.close();
  assert.deepEqual(reply, { kind: 'ok', result: { answered: true, published: false } });
  assert.deepEqual(api.seen, [{ url: '/api/v1/mta-sts?domain=example.com', agent: action.USER_AGENT }]);
});

test('client: a 429 is waited out for as long as Retry-After says, then tried again', async () => {
  const api = await stub((req, res, n) => (n === 1
    ? json(res, 429, { error: 'Too many requests' }, { 'Retry-After': '7' })
    : json(res, 200, { result: { answered: true, published: true } })));
  const h = harness(api.base);
  const reply = await action.fetchCheck('tls-rpt', 'example.com', { fetch, ...h.deps });
  await api.close();
  assert.equal(reply.kind, 'ok');
  assert.deepEqual(h.slept, [7]);
  assert.equal(api.seen.length, 2);
});

test('client: a long Retry-After is capped, and a limit that never lifts is no answer', async () => {
  const api = await stub((req, res) => json(res, 429, { error: 'Too many requests' }, { 'Retry-After': '3600' }));
  const h = harness(api.base);
  const reply = await action.fetchCheck('dmarc', 'example.com', { fetch, ...h.deps });
  await api.close();
  assert.deepEqual(reply, { kind: 'no-answer', detail: "the API is rate limiting this runner's address (HTTP 429)." });
  assert.deepEqual(h.slept, [60, 60]);
  assert.equal(api.seen.length, action.MAX_ATTEMPTS);
});

test('client: a server error is retried and then reported as no answer', async () => {
  const api = await stub((req, res) => { res.writeHead(503); res.end('<html>down</html>'); });
  const h = harness(api.base);
  const reply = await action.fetchCheck('spf', 'example.com', { fetch, ...h.deps });
  await api.close();
  assert.deepEqual(reply, { kind: 'no-answer', detail: 'the API returned HTTP 503.' });
  assert.equal(api.seen.length, action.MAX_ATTEMPTS);
});

test('client: a refusal is not retried, and a page that is not JSON is no answer', async () => {
  const refused = await stub((req, res) => { res.writeHead(403); res.end('Forbidden'); });
  let h = harness(refused.base);
  assert.deepEqual(await action.fetchCheck('ssl', 'example.com', { fetch, ...h.deps }),
    { kind: 'no-answer', detail: 'the API returned HTTP 403.' });
  await refused.close();
  assert.equal(refused.seen.length, 1);

  const html = await stub((req, res) => { res.writeHead(200, { 'Content-Type': 'text/html' }); res.end('<html>hello</html>'); });
  h = harness(html.base);
  assert.deepEqual(await action.fetchCheck('ssl', 'example.com', { fetch, ...h.deps }),
    { kind: 'no-answer', detail: 'the API reply could not be read.' });
  await html.close();
});

test('client: an API that cannot be reached is no answer', async () => {
  const api = await stub(() => {});
  const base = api.base;
  await api.close();
  const h = harness(base);
  const reply = await action.fetchCheck('dmarc', 'example.com', { fetch, ...h.deps });
  assert.equal(reply.kind, 'no-answer');
  assert.match(reply.detail, /^the API could not be reached \(/);
});

test('client: a reply that never comes times out as no answer', async () => {
  const api = await stub(() => { /* never answers */ });
  const h = harness(api.base);
  const reply = await action.fetchCheck('dmarc', 'example.com', { fetch, ...h.deps, timeoutMs: 150 });
  await api.close();
  assert.deepEqual(reply, { kind: 'no-answer', detail: 'the API could not be reached (it timed out).' });
});

function runFiles() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsc-'));
  const out = path.join(dir, 'output');
  const summary = path.join(dir, 'summary');
  fs.writeFileSync(out, '');
  fs.writeFileSync(summary, '');
  return { out, summary, env: { GITHUB_OUTPUT: out, GITHUB_STEP_SUMMARY: summary } };
}

function outputs(file) {
  const found = {};
  const body = fs.readFileSync(file, 'utf8');
  for (const m of body.matchAll(/^([a-z-]+)<<(dsc_[0-9a-f-]+)\n([\s\S]*?)\n\2\n/gm)) found[m[1]] = m[3];
  return found;
}

const REPLIES = {
  'dmarc': { answered: true, published: true, record: 'v=DMARC1; p=reject', policy: 'reject', pct: 100, problems: [] },
  'spf': { answered: true, published: true, record: 'v=spf1 -all', all: '-', dns_lookups: 0, problems: [] },
  'mta-sts': { answered: true, published: false },
  'tls-rpt': { answered: false, detail: 'The DNS lookup did not complete.' },
};
const byCheck = (table) => (req, res) => {
  const check = /\/api\/v1\/([a-z-]+)\?/.exec(req.url)[1];
  json(res, 200, { domain: 'example.com', check, result: table[check] });
};

test('run: everything passes -> exit 0, result "pass"', async () => {
  const api = await stub(byCheck(REPLIES));
  const h = harness(api.base);
  const files = runFiles();
  const code = await action.main({ ...files.env, ...inputs({ domain: 'example.com' }) }, h.deps);
  await api.close();
  assert.equal(code, 0);
  const out = outputs(files.out);
  assert.equal(out.result, 'pass');
  assert.equal(out.failed, '');
  assert.equal(out.unanswered, '');
  assert.deepEqual(JSON.parse(out.report).checks.map((c) => [c.check, c.status]), [['dmarc', 'pass'], ['spf', 'pass']]);
  assert.ok(!h.lines.some((line) => line.startsWith('::')), 'a clean run raises no annotation');
  assert.match(fs.readFileSync(files.summary, 'utf8'), /<code>v=DMARC1; p=reject<\/code>/);
});

test('run: one failure -> exit 1, an error annotation, and the rest still reported', async () => {
  const api = await stub(byCheck(REPLIES));
  const h = harness(api.base);
  const files = runFiles();
  const code = await action.main({ ...files.env, ...inputs({ domain: 'example.com', checks: 'dmarc mta-sts spf' }) }, h.deps);
  await api.close();
  assert.equal(code, 1);
  const out = outputs(files.out);
  assert.equal(out.result, 'fail');
  assert.equal(out.failed, 'mta-sts');
  assert.deepEqual(h.lines.filter((line) => line.startsWith('::')),
    ['::error title=MTA-STS for example.com::No MTA-STS record is published.']);
  assert.equal(api.seen.length, 3, 'a failure does not stop the later checks');
});

test('run: no answer warns by default, fails on request, and is silent when ignored', async () => {
  const run = async (mode) => {
    const api = await stub(byCheck(REPLIES));
    const h = harness(api.base);
    const files = runFiles();
    const map = { domain: 'example.com', checks: 'dmarc tls-rpt' };
    if (mode) map['on-no-answer'] = mode;
    const code = await action.main({ ...files.env, ...inputs(map) }, h.deps);
    await api.close();
    return { code, out: outputs(files.out), commands: h.lines.filter((line) => line.startsWith('::')), summary: fs.readFileSync(files.summary, 'utf8') };
  };
  const warned = await run(null);
  assert.equal(warned.code, 0);
  assert.equal(warned.out.result, 'no-answer');
  assert.equal(warned.out.unanswered, 'tls-rpt');
  assert.deepEqual(warned.commands, ['::warning title=TLS-RPT for example.com::No answer%3A The DNS lookup did not complete.'.replace('%3A', ':')]);
  assert.match(warned.summary, /No answer/);

  const strict = await run('fail');
  assert.equal(strict.code, 1);
  assert.equal(strict.out.result, 'no-answer');
  assert.equal(strict.out.failed, '', 'no answer is never listed as a failure');
  assert.match(strict.commands[0], /^::error title=TLS-RPT for example\.com::No answer/);

  const ignored = await run('ignore');
  assert.equal(ignored.code, 0);
  assert.equal(ignored.out.result, 'no-answer', 'ignoring it does not turn it into a pass');
  assert.deepEqual(ignored.commands, []);
});

test('run: a domain the API refuses stops the step with the API\'s own sentence', async () => {
  const api = await stub((req, res) => json(res, 400, { error: 'That is not a public domain name. Internal names and IP addresses are refused.' }));
  const h = harness(api.base);
  const files = runFiles();
  const code = await action.main({ ...files.env, ...inputs({ domain: 'intranet.corp' }) }, h.deps);
  await api.close();
  assert.equal(code, 1);
  assert.equal(api.seen.length, 1);
  assert.deepEqual(h.lines.filter((line) => line.startsWith('::')),
    ['::error title=Domain Security Check::intranet.corp%3A That is not a public domain name. Internal names and IP addresses are refused.'.replace('%3A', ':')]);
  assert.deepEqual(outputs(files.out), {});
});

test('run: a bad input stops before anything is sent', async () => {
  const api = await stub(byCheck(REPLIES));
  const h = harness(api.base);
  const code = await action.main(inputs({ domain: 'example.com', checks: 'dkim' }), h.deps);
  await api.close();
  assert.equal(code, 1);
  assert.equal(api.seen.length, 0);
  assert.match(h.lines[0], /^::error title=Domain Security Check::Unknown check "dkim"/);
});

test('run: a hostile record cannot issue runner commands or markup', async () => {
  const hostile = 'v=DMARC1; p=reject\n::error::owned\r\n##[add-mask]x </code><script>alert(1)</script> | **bold**';
  const api = await stub(byCheck({
    dmarc: { ...REPLIES.dmarc, record: hostile, problems: ['line one\n::warning::two', '##[stop-commands]tok'] },
  }));
  const h = harness(api.base);
  const files = runFiles();
  const code = await action.main({ ...files.env, ...inputs({ domain: 'example.com', checks: 'dmarc' }) }, h.deps);
  await api.close();
  assert.equal(code, 0);
  for (const line of h.lines) {
    assert.ok(!/[\r\n]/.test(line), 'one log line per call');
    assert.ok(!line.trimStart().startsWith('::'), `no command at the start of a line: ${line}`);
    assert.ok(!line.includes('##['), `no legacy command anywhere in a line: ${line}`);
  }
  const summary = fs.readFileSync(files.summary, 'utf8');
  assert.ok(!summary.includes('<script>'), 'markup in a record is escaped');
  assert.ok(!/\n\s*\n[\s\S]*<\/table>/.test(summary), 'no blank line inside the block, so Markdown is never parsed in it');
  const out = fs.readFileSync(files.out, 'utf8');
  assert.equal((out.match(/^result<</gm) || []).length, 1, 'a record cannot add an output');
});
