// Demo tamper pinning test.
// Loads the real homepage (site/index.html) and the real demo component
// (site/assets/demo-elite.js) in jsdom and drives the tamper scenario
// through the component's own UI handlers. The one stand-in is the
// sandboxed guest runner (window.runsealDemoRun), which needs a real
// browser's iframe+Worker sandbox; it is stubbed with the exact output
// the built-in clean program deterministically produces. Everything
// under test (receipt construction, the tamper handler, the in-page
// verify handler) is the shipped code, hashing with real SHA-256.
//
// Pinned property:
//   1. before tampering, the demo receipt verifies (DEMO verdict, all
//      four hashes recompute);
//   2. the tamper button changes exactly ONE field of the sealed demo
//      receipt, stdout, and inside stdout exactly one character (the
//      "1" of "score: 100%" becomes "9");
//   3. the stored stdout_sha256 is NOT recomputed by the tamper;
//   4. verifying after the tamper FAILs and names the stdout hash
//      check (stdout_sha256), and no other field.
// Usage: node demo_tamper_pin.js [siteDir]   (needs jsdom resolvable)
// Exit 0 = all assertions pass; exit 1 = a named assertion failed.
const fs = require('fs');
const path = require('path');
let JSDOM;
try { ({ JSDOM } = require('jsdom')); }
catch (e) {
  const alt = process.env.RS_JSDOM_DIR;
  if (alt) ({ JSDOM } = require(path.join(alt, 'node_modules', 'jsdom')));
  else { console.error('FAIL jsdom not resolvable (set RS_JSDOM_DIR)'); process.exit(1); }
}
const { webcrypto } = require('node:crypto');

let SITE = process.argv[2] || process.env.RS_SITE_DIR;
if (!SITE) {
  const sub = path.join(__dirname, '..', 'site');
  SITE = fs.existsSync(path.join(sub, 'index.html')) ? sub : path.join(__dirname, '..');
}
const html = fs.readFileSync(path.join(SITE, 'index.html'), 'utf8');
const demoSrc = fs.readFileSync(path.join(SITE, 'assets', 'demo-elite.js'), 'utf8');

const results = [];
function check(name, ok, detail) {
  results.push({ name, ok: !!ok });
  console.log((ok ? 'PASS ' : 'FAIL ') + name + (detail ? ' :: ' + detail : ''));
  if (!ok) process.exitCode = 1;
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function waitFor(fn, timeout = 15000, step = 100) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeout) { if (fn()) return; await sleep(step); }
  throw new Error('waitFor timeout');
}

(async () => {
  const dom = new JSDOM(html, { url: 'https://runseal.tech/', runScripts: 'dangerously', pretendToBeVisual: true });
  const { window } = dom;
  Object.defineProperty(window, 'crypto', { value: webcrypto, configurable: true });
  const { TextEncoder, TextDecoder } = require('node:util');
  window.TextEncoder = TextEncoder; window.TextDecoder = TextDecoder;
  window.HTMLElement.prototype.scrollIntoView = function () {};
  let seenCode = null;
  window.runsealDemoRun = async (code) => {
    seenCode = code;
    return { lines: ['answers: def parse(x) | return sorted(xs) | class Cache', 'tasks solved: 3', 'score: 100%'], exit: 0, err: '' };
  };
  window.eval(demoSrc);
  const doc = window.document;
  const mount = doc.querySelector('.rsd-mount');
  check('homepage mounts the demo component', !!mount);
  doc.querySelector('[data-scen="tamper"]').click();
  doc.querySelector('.rsd-run').click();
  await waitFor(() => {
    const pre = doc.querySelector('#demo-receipt');
    const btn = doc.querySelector('[data-act="tamper"]');
    return pre && btn && !btn.hidden && pre.textContent.includes('score: 100%');
  });
  check('guest code handed to the runner is the clean program', typeof seenCode === 'string' && seenCode.includes('tasks solved'));
  const before = JSON.parse(doc.querySelector('#demo-receipt').textContent);
  check('sealed receipt carries score: 100% in stdout', before.stdout.includes('score: 100%'));
  // Control: verify before tampering.
  doc.querySelector('[data-act="verify"]').click();
  await waitFor(() => doc.querySelector('.rsd-verdict').textContent.includes('DEMO RECEIPT'));
  const v0 = doc.querySelector('.rsd-verdict').textContent;
  check('pre-tamper verify renders DEMO, all four hashes recompute', v0.includes('all four recompute'));
  // Tamper through the real button handler.
  doc.querySelector('[data-act="tamper"]').click();
  await sleep(200);
  const after = JSON.parse(doc.querySelector('#demo-receipt').textContent);
  const keys = new Set([...Object.keys(before), ...Object.keys(after)]);
  const changed = [...keys].filter(k => JSON.stringify(before[k]) !== JSON.stringify(after[k]));
  check('tamper changes exactly one receipt field', changed.length === 1, 'changed=' + JSON.stringify(changed));
  check('the one changed field is stdout', changed[0] === 'stdout');
  const a = before.stdout, b = after.stdout;
  let diffs = 0, diffIdx = -1;
  if (a.length === b.length) for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) { diffs++; diffIdx = i; }
  check('stdout differs by exactly one character, same length', a.length === b.length && diffs === 1,
    `len ${a.length}->${b.length}, char diffs=${diffs}, at index ${diffIdx}: '${a[diffIdx]}' -> '${b[diffIdx]}'`);
  check('the flipped character is the 1 of score: 100% becoming 9',
    a.slice(diffIdx - 7, diffIdx + 4) === 'score: 100%' && b.slice(diffIdx - 7, diffIdx + 4) === 'score: 900%',
    `context '${b.slice(Math.max(0, diffIdx - 7), diffIdx + 4)}'`);
  check('stored stdout_sha256 unchanged by the tamper (seal not recomputed)', after.stdout_sha256 === before.stdout_sha256);
  check('all other stored hashes unchanged', ['code_sha256', 'inputs_sha256', 'stderr_sha256'].every(k => after[k] === before[k]));
  // Verify after tampering.
  doc.querySelector('[data-act="verify"]').click();
  await waitFor(() => doc.querySelector('.rsd-verdict').textContent.includes('VERDICT: FAIL'));
  const v1 = doc.querySelector('.rsd-verdict').textContent;
  check('post-tamper verify FAILs', v1.includes('VERDICT: FAIL'));
  check('the FAIL names the stdout hash check (stdout_sha256)', v1.includes('stdout_sha256') && v1.includes('the stdout hash'),
    v1.slice(v1.indexOf('The part'), v1.indexOf('The part') + 130));
  check('the FAIL names no other field', !/code hash|inputs hash|stderr hash/.test(v1.replace('the stdout hash, stdout_sha256', '')));
  const failed = results.filter(r => !r.ok);
  console.log(failed.length === 0 ? `ALL ${results.length} CHECKS PASS` : `${failed.length} of ${results.length} CHECKS FAILED`);
  process.exit(process.exitCode || 0);
})().catch(e => { console.error('FAIL harness error:', e.message); process.exit(1); });
