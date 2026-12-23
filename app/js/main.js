// FileSecure tool page. Talks to the Web Worker only through CryptoClient.
import {
  CryptoClient, detectCapabilities, parseHeader, parseMasterKey, formatMasterKey, generateMasterKey,
  MODE, ALG, HEADER_LEN, formatBytes,
} from '../../src/index.js';
import { formatDuration, formatSpeed } from './format.js';
import { ProgressTracker } from './progress.js';
import { evaluatePassword, SCORE_LABELS } from './policy.js';
import { loadStrength } from './strength.js';
import { extractKeyText, keyFileText } from './keytext.js';
import { userMessage } from './messages.js';
import { initThemeToggle } from '../../assets/js/theme.js';

// Everything runs inside start(), called by boot.js, so a framed page can be refused before anything is wired up.
export function start() {
  const $ = (id) => document.getElementById(id);
  const BIG_FILE_BYTES = 10 * 1024 ** 3; // 10 GiB: show the big-file warning
  const MIN_FSEC_BYTES = HEADER_LEN + 4 + 16 + 16; // header + length + metadata tag + one data tag
  const caps = detectCapabilities();

  let client = null;
  const getClient = () => (client ??= CryptoClient.create());

  function setNotice(el, text) {
    el.textContent = text || '';
    el.hidden = !text;
  }

  // ------------------------------------------------------------------ screens
  const SCREENS = ['home', 'encrypt', 'decrypt', 'working', 'done'];
  function show(name) {
    for (const s of SCREENS) $(`screen-${s}`).hidden = s !== name;
    window.scrollTo(0, 0);
    $(`screen-${name}`).querySelector('[data-focus]')?.focus();
  }

  function checkSupport() {
    let msg = '';
    if (!caps.secureContext) msg = 'FileSecure needs a secure connection (https) and a modern browser. Open this page over https.';
    else if (!caps.worker) msg = 'This browser cannot run Web Workers, which FileSecure needs. Please use a current version of Chrome, Edge, Firefox or Safari.';
    if (msg) {
      setNotice($('support-error'), msg);
      $('btn-go-encrypt').disabled = true;
      $('btn-go-decrypt').disabled = true;
      return;
    }
    if (!caps.fileSystemAccess) {
      setNotice($('note-browser'),
        `This browser keeps the result in memory, so it can only handle files up to ${formatBytes(caps.memoryCapBytes)}. ` +
        'Use Chrome or Edge on a computer for bigger files.');
    }
  }

  // ------------------------------------------------------------------ small helpers
  function bigFileText(size) {
    return `This is a big file (${formatBytes(size)}). You need about ${formatBytes(size)} of free disk space for the result, ` +
      'and it can take a long time. Keep this tab open and your computer awake. If it stops, you have to start again.';
  }

  function tooBigText(size) {
    return `This file is ${formatBytes(size)}. This browser can only handle files up to ${formatBytes(caps.memoryCapBytes)}. ` +
      'Use Chrome or Edge on a computer for bigger files.';
  }

  function fileNameTokens(name) {
    if (!name) return [];
    const base = name.replace(/\.[^.]*$/, '');
    return [base, ...base.split(/[^A-Za-z0-9]+/)].filter((t) => t.length >= 3);
  }

  function downloadText(name, text) {
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  }

  async function copyText(text, statusEl) {
    const fail = 'Could not copy. Select the key text and copy it by hand.';
    try {
      // Some browsers never answer a clipboard request that needs permission, so we stop waiting after 3 s.
      await Promise.race([
        navigator.clipboard.writeText(text),
        new Promise((_, reject) => setTimeout(() => reject(new Error('timeout')), 3000)),
      ]);
      statusEl.textContent = 'Copied.';
    } catch {
      statusEl.textContent = fail;
    }
  }

  function wirePasswordToggle(buttonId, inputIds) {
    const btn = $(buttonId);
    btn.addEventListener('click', () => {
      const showIt = btn.getAttribute('aria-pressed') !== 'true';
      btn.setAttribute('aria-pressed', String(showIt));
      btn.textContent = showIt ? 'Hide' : 'Show';
      for (const id of inputIds) $(id).type = showIt ? 'text' : 'password';
    });
  }
  function resetToggle(buttonId, inputIds) {
    $(buttonId).setAttribute('aria-pressed', 'false');
    $(buttonId).textContent = 'Show';
    for (const id of inputIds) $(id).type = 'password';
  }

  function wireDrop(dropId, inputId, onFile) {
    const drop = $(dropId);
    const input = $(inputId);
    input.addEventListener('change', () => onFile(input.files?.[0] ?? null));
    for (const t of ['dragenter', 'dragover']) drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add('over'); });
    for (const t of ['dragleave', 'drop']) drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove('over'); });
    drop.addEventListener('drop', (e) => { const f = e.dataTransfer?.files?.[0]; if (f) onFile(f); });
  }

  // Save dialog (Chromium). Must be called straight from a click, before any other await.
  async function pickSaveHandle(suggestedName, extension) {
    const opts = { suggestedName };
    if (extension) opts.types = [{ description: `${extension.toUpperCase()} file`, accept: { 'application/octet-stream': [`.${extension}`] } }];
    return window.showSaveFilePicker(opts);
  }

  // ------------------------------------------------------------------ jobs (progress, wake lock, cancel)
  let activeJob = null;
  let wakeLock = null;
  const warnBeforeUnload = (e) => { e.preventDefault(); e.returnValue = ''; };

  async function acquireWakeLock() {
    try { wakeLock = (await navigator.wakeLock?.request('screen')) ?? null; } catch { wakeLock = null; }
  }
  function releaseWakeLock() {
    wakeLock?.release().catch(() => {});
    wakeLock = null;
  }
  document.addEventListener('visibilitychange', () => {
    if (activeJob && document.visibilityState === 'visible') acquireWakeLock();
  });

  function paintProgress(p, state) {
    $('work-fill').style.setProperty('--p', String(p.percent));
    $('work-bar').setAttribute('aria-valuenow', String(p.percent));
    $('work-percent').textContent = `${p.percent}%`;
    $('work-speed').textContent = formatSpeed(p.speed);
    $('work-eta').textContent = `time left: ${formatDuration(p.etaSeconds)}`;
    const quarter = Math.floor(p.percent / 25);
    if (quarter !== state.quarter) { state.quarter = quarter; $('work-sr').textContent = `${p.percent}% done`; }
  }

  // begin(onProgress) must return a job: { promise, cancel }. Resolves with the job result, or throws.
  async function runJob({ title, label, begin }) {
    show('working');
    $('work-title').textContent = title;
    $('work-file').textContent = label;
    $('work-sr').textContent = '';
    $('work-cancel').disabled = false;
    $('work-cancel').textContent = 'Cancel';
    const tracker = new ProgressTracker();
    const paintState = { quarter: -1 };
    paintProgress({ percent: 0, speed: null, etaSeconds: null }, paintState);
    let lastPaint = 0;
    const onProgress = (done, total) => {
      const now = performance.now();
      if (now - lastPaint < 100 && done < total) return;
      lastPaint = now;
      paintProgress(tracker.update(done, total), paintState);
    };
    const job = begin(onProgress);
    activeJob = job;
    window.addEventListener('beforeunload', warnBeforeUnload);
    await acquireWakeLock();
    try {
      return await job.promise;
    } finally {
      activeJob = null;
      releaseWakeLock();
      window.removeEventListener('beforeunload', warnBeforeUnload);
    }
  }

  $('work-cancel').addEventListener('click', () => {
    activeJob?.cancel();
    $('work-cancel').disabled = true;
    $('work-cancel').textContent = 'Cancelling…';
  });

  // ------------------------------------------------------------------ done screen
  let doneState = null;
  function leaveDone() {
    if (doneState?.url) URL.revokeObjectURL(doneState.url);
    doneState = null;
    $('done-download').removeAttribute('href');
    $('done-key-text').textContent = '';
    $('done-key-status').textContent = '';
  }

  function showDone({ title, text, res, keyText, alg, fileName, again }) {
    leaveDone();
    doneState = { again, keyText, alg, fileName, url: null };
    $('done-title').textContent = title;
    $('done-text').textContent = text;
    const hasBlob = !!res.blob;
    $('done-download-box').hidden = !hasBlob;
    if (hasBlob) {
      doneState.url = URL.createObjectURL(res.blob);
      const a = $('done-download');
      a.href = doneState.url;
      a.download = res.outName;
      a.textContent = `Download ${res.outName} (${formatBytes(res.blob.size)})`;
    }
    $('done-key-box').hidden = !keyText;
    $('done-key-text').textContent = keyText || '';
    $('done-again').textContent = again === 'encrypt' ? 'Encrypt another file' : 'Decrypt another file';
    show('done');
  }
  $('done-again').addEventListener('click', () => { const a = doneState?.again; leaveDone(); a === 'encrypt' ? openEncrypt() : openDecrypt(); });
  $('done-home').addEventListener('click', () => goHome());
  $('done-key-copy').addEventListener('click', () => copyText(doneState?.keyText ?? '', $('done-key-status')));
  $('done-key-download').addEventListener('click', () => {
    if (doneState) downloadText(`${doneState.fileName}.key.txt`, keyFileText({ keyText: doneState.keyText, alg: doneState.alg, fileName: doneState.fileName }));
  });

  // ================================================================== ENCRYPT
  const enc = { file: null, alg: 256, mode: 'password', key: null, keyText: '', policy: null, timer: null, runId: 0 };
  const ENC_PW_IDS = ['enc-pw', 'enc-pw2'];

  function resetEncrypt() {
    clearTimeout(enc.timer);
    enc.runId++;
    enc.key?.fill(0);
    Object.assign(enc, { file: null, alg: 256, mode: 'password', key: null, keyText: '', policy: null });
    $('enc-file').value = '';
    $('enc-file-info').textContent = '';
    for (const id of ['enc-file-error', 'enc-big-warning', 'enc-error']) setNotice($(id), '');
    document.querySelector('input[name="enc-alg"][value="256"]').checked = true;
    document.querySelector('input[name="enc-mode"][value="password"]').checked = true;
    for (const id of ENC_PW_IDS) $(id).value = '';
    resetToggle('enc-pw-toggle', ENC_PW_IDS);
    $('enc-password-box').hidden = false;
    $('enc-key-box').hidden = true;
    $('enc-key-text').textContent = '';
    $('enc-key-saved').checked = false;
    $('enc-key-status').textContent = '';
    $('enc-gen-status').textContent = '';
    paintStrength('', null, '');
    refreshEncrypt();
  }

  function openEncrypt() {
    resetEncrypt();
    show('encrypt');
    loadStrength(); // start loading the strength library now
  }

  function chooseEncFile(file) {
    enc.file = null;
    setNotice($('enc-file-error'), '');
    setNotice($('enc-big-warning'), '');
    $('enc-file-info').textContent = '';
    if (file) {
      if (!caps.fileSystemAccess && file.size > caps.memoryCapBytes) {
        setNotice($('enc-file-error'), tooBigText(file.size));
      } else {
        enc.file = file;
        $('enc-file-info').textContent = `${file.name} · ${formatBytes(file.size)}`;
        if (file.size >= BIG_FILE_BYTES) setNotice($('enc-big-warning'), bigFileText(file.size));
      }
    }
    schedulePasswordCheck(); // the file name is part of the password check
    refreshEncrypt();
  }

  function paintStrength(pw, strength, source) {
    const meter = $('enc-meter');
    if (!pw || !strength) {
      meter.dataset.score = '';
      meter.setAttribute('aria-label', 'Password strength: not set yet');
      $('enc-strength-text').textContent = '';
    } else {
      meter.dataset.score = String(strength.score);
      meter.setAttribute('aria-label', `Password strength: ${SCORE_LABELS[strength.score]}`);
      const parts = [`Strength: ${SCORE_LABELS[strength.score]}${source === 'basic' ? ' (basic check)' : ''}.`];
      if (strength.warning) parts.push(strength.warning);
      if (strength.score < 3 && strength.suggestions?.length) parts.push(strength.suggestions.join(' '));
      $('enc-strength-text').textContent = parts.join(' ');
    }
    const checks = enc.policy?.checks ?? {};
    for (const li of $('enc-checklist').querySelectorAll('li')) {
      const ok = !!checks[li.dataset.check];
      li.dataset.ok = String(ok);
      li.querySelector('.mark').textContent = ok ? '✓' : '○';
      li.querySelector('.state').textContent = ok ? 'Done: ' : 'Not done: ';
    }
  }

  async function runPasswordCheck() {
    const id = ++enc.runId;
    const pw = $('enc-pw').value;
    const pw2 = $('enc-pw2').value;
    let strength = null;
    let source = '';
    if (pw) {
      const lib = await loadStrength();
      if (id !== enc.runId) return; // a newer check started
      strength = lib.check(pw, fileNameTokens(enc.file?.name));
      source = lib.source;
    }
    enc.policy = evaluatePassword({ password: pw, confirm: pw2, strength });
    paintStrength(pw, strength, source);
    refreshEncrypt();
  }

  function schedulePasswordCheck() {
    enc.policy = null;
    refreshEncrypt();
    clearTimeout(enc.timer);
    enc.timer = setTimeout(runPasswordCheck, 100);
  }

  function refreshEncrypt() {
    let hint = '';
    if (!enc.file) hint = 'Choose a file first.';
    else if (enc.mode === 'password') {
      if (!$('enc-pw').value) hint = 'Enter a password.';
      else if (!enc.policy) hint = 'Checking password strength…';
      else hint = enc.policy.firstProblem;
    } else if (!enc.key) hint = 'Making your key…';
    else if (!$('enc-key-saved').checked) hint = 'Save your key, then tick the box.';
    $('enc-start').disabled = !!hint;
    $('enc-start-hint').textContent = hint;
  }

  async function makeKey() {
    enc.key?.fill(0);
    enc.key = null;
    enc.keyText = '';
    $('enc-key-text').textContent = '';
    $('enc-key-saved').checked = false;
    $('enc-key-status').textContent = '';
    refreshEncrypt();
    const key = generateMasterKey(enc.alg);
    const text = await formatMasterKey(key);
    if (enc.mode !== 'key' || key.length * 8 !== enc.alg) {
      key.fill(0); // the user changed the choice meanwhile
      return;
    }
    enc.key = key;
    enc.keyText = text;
    $('enc-key-text').textContent = text;
    refreshEncrypt();
  }

  function setEncMode(mode) {
    enc.mode = mode;
    $('enc-password-box').hidden = mode !== 'password';
    $('enc-key-box').hidden = mode !== 'key';
    if (mode === 'key') {
      makeKey();
    } else {
      enc.key?.fill(0);
      enc.key = null;
      enc.keyText = '';
      schedulePasswordCheck();
    }
    refreshEncrypt();
  }

  async function startEncrypt() {
    const file = enc.file;
    if (!file) return;
    setNotice($('enc-error'), '');
    let handle = null;
    if (caps.fileSystemAccess) {
      try {
        handle = await pickSaveHandle(`${file.name}.fsec`, 'fsec'); // first await: keeps the click permission
      } catch (e) {
        if (e?.name === 'AbortError') return; // the user closed the dialog
        setNotice($('enc-error'), 'Could not open the Save dialog. Please try again.');
        return;
      }
    }
    const secret = enc.mode === 'password' ? $('enc-pw').value : enc.key.slice();
    const keyText = enc.mode === 'key' ? enc.keyText : '';
    const alg = enc.alg;
    try {
      const res = await runJob({
        title: 'Encrypting…',
        label: `${file.name} · ${formatBytes(file.size)}`,
        begin: (onProgress) => getClient().encrypt({ file, handle, alg, mode: enc.mode, secret }, { onProgress }),
      });
      resetEncrypt(); // clears the password fields and wipes the key bytes
      showDone({
        title: 'File encrypted',
        text: handle ? `Saved as ${handle.name} (${formatBytes(res.bytes)}).` : 'Your encrypted file is ready.',
        res, keyText, alg, fileName: file.name, again: 'encrypt',
      });
    } catch (e) {
      show('encrypt');
      setNotice($('enc-error'), userMessage(e));
      refreshEncrypt();
    } finally {
      if (secret instanceof Uint8Array) secret.fill(0);
    }
  }

  wireDrop('enc-drop', 'enc-file', chooseEncFile);
  for (const r of document.querySelectorAll('input[name="enc-alg"]')) {
    r.addEventListener('change', () => { enc.alg = Number(r.value); if (enc.mode === 'key') makeKey(); });
  }
  for (const r of document.querySelectorAll('input[name="enc-mode"]')) {
    r.addEventListener('change', () => setEncMode(r.value));
  }
  for (const id of ENC_PW_IDS) $(id).addEventListener('input', schedulePasswordCheck);
  wirePasswordToggle('enc-pw-toggle', ENC_PW_IDS);
  $('enc-gen').addEventListener('click', async () => {
    const { generatePassphrase } = await import('./passphrase.js');
    const p = generatePassphrase();
    $('enc-pw').value = p;
    $('enc-pw2').value = p;
    $('enc-pw-toggle').setAttribute('aria-pressed', 'true');
    $('enc-pw-toggle').textContent = 'Hide';
    for (const id of ENC_PW_IDS) $(id).type = 'text';
    $('enc-gen-status').textContent = 'Passphrase made and filled in. Write it down or save it now. It is not stored anywhere.';
    schedulePasswordCheck();
  });
  $('enc-key-saved').addEventListener('change', refreshEncrypt);
  $('enc-key-copy').addEventListener('click', () => copyText(enc.keyText, $('enc-key-status')));
  $('enc-key-download').addEventListener('click', () => {
    if (enc.key) downloadText(`${enc.file?.name ?? 'file'}.key.txt`, keyFileText({ keyText: enc.keyText, alg: enc.alg, fileName: enc.file?.name }));
  });
  $('enc-start').addEventListener('click', startEncrypt);
  $('enc-back').addEventListener('click', () => goHome());

  // ================================================================== DECRYPT
  const dec = { file: null, header: null, session: null, busy: false };
  const DEC_KIND = () => (dec.header?.keyMode === MODE.PASSWORD ? 'password' : 'key');

  function discardSession() {
    if (dec.session) getClient().discard(dec.session.jobId);
    dec.session = null;
  }

  function resetDecrypt() {
    discardSession();
    Object.assign(dec, { file: null, header: null, busy: false });
    $('dec-file').value = '';
    $('dec-file-info').textContent = '';
    for (const id of ['dec-file-error', 'dec-error', 'dec-save-error', 'dec-name-note', 'dec-big-warning']) setNotice($(id), '');
    $('dec-pw').value = '';
    $('dec-key').value = '';
    resetToggle('dec-pw-toggle', ['dec-pw']);
    $('dec-status').textContent = '';
    $('dec-secret-card').hidden = true;
    $('dec-opened').hidden = true;
    $('dec-check').disabled = false;
  }

  function openDecrypt() {
    resetDecrypt();
    show('decrypt');
  }

  async function chooseDecFile(file) {
    resetDecrypt();
    if (!file) return;
    try {
      if (file.size < MIN_FSEC_BYTES) {
        throw Object.assign(new Error('short'), { code: file.size < HEADER_LEN ? 'NOT_FSEC' : 'TRUNCATED' });
      }
      const first = new Uint8Array(await file.slice(0, HEADER_LEN).arrayBuffer());
      const header = parseHeader(first); // throws NOT_FSEC, BAD_VERSION, ...
      dec.file = file;
      dec.header = header;
    } catch (e) {
      setNotice($('dec-file-error'), e instanceof Error && e.code ? userMessage(e) : 'The file could not be read.');
      return;
    }
    const bits = dec.header.alg === ALG.AES128 ? 128 : 256;
    const kind = DEC_KIND();
    $('dec-file-info').textContent = `${file.name} · ${formatBytes(file.size)} · AES-${bits}, unlocks with a ${kind === 'password' ? 'password' : 'random key'}`;
    $('dec-secret-kind').textContent = kind;
    $('dec-password-box').hidden = kind !== 'password';
    $('dec-key-box').hidden = kind !== 'key';
    $('dec-secret-card').hidden = false;
  }

  async function checkDecrypt() {
    if (!dec.file || dec.busy) return;
    setNotice($('dec-error'), '');
    let secret;
    if (DEC_KIND() === 'password') {
      secret = $('dec-pw').value;
      if (!secret) { setNotice($('dec-error'), 'Enter the password.'); $('dec-pw').focus(); return; }
    } else {
      try {
        const { key, alg } = await parseMasterKey(extractKeyText($('dec-key').value));
        const want = dec.header.alg === ALG.AES128 ? 128 : 256;
        if (alg !== want) {
          setNotice($('dec-error'), `This key is for AES-${alg}, but the file uses AES-${want}.`);
          return;
        }
        secret = key;
      } catch (e) {
        setNotice($('dec-error'), userMessage(e));
        $('dec-key').focus();
        return;
      }
    }
    dec.busy = true;
    $('dec-check').disabled = true;
    $('dec-status').textContent = DEC_KIND() === 'password' ? 'Checking the password. This can take a moment…' : 'Checking the key…';
    try {
      const opened = await getClient().open({ file: dec.file, secret }).promise;
      dec.session = opened;
      showOpened(opened.meta);
    } catch (e) {
      setNotice($('dec-error'), userMessage(e));
      $('dec-key-box').hidden ? $('dec-pw').select() : $('dec-key').focus();
    } finally {
      dec.busy = false;
      $('dec-check').disabled = false;
      $('dec-status').textContent = '';
    }
  }

  function showOpened(meta) {
    $('dec-name').textContent = meta.name;
    $('dec-size').textContent = formatBytes(meta.size);
    $('dec-date').textContent = meta.modified != null ? new Date(meta.modified).toLocaleString() : 'not stored';
    setNotice($('dec-name-note'), meta.originalName !== meta.name ? 'The name stored in the file had unsafe characters, so it was cleaned.' : '');
    setNotice($('dec-big-warning'), meta.size >= BIG_FILE_BYTES ? bigFileText(meta.size) : '');
    const tooBig = !caps.fileSystemAccess && meta.size > caps.memoryCapBytes;
    setNotice($('dec-save-error'), tooBig ? tooBigText(meta.size) : '');
    $('dec-save').disabled = tooBig;
    $('dec-secret-card').hidden = true;
    $('dec-opened').hidden = false;
    $('dec-save').focus();
  }

  async function saveDecrypted() {
    const session = dec.session;
    if (!session) return;
    const meta = session.meta;
    setNotice($('dec-save-error'), '');
    let handle = null;
    if (caps.fileSystemAccess) {
      try {
        const ext = /\.([A-Za-z0-9]{1,10})$/.exec(meta.name)?.[1];
        handle = await pickSaveHandle(meta.name, ext); // first await: keeps the click permission
      } catch (e) {
        if (e?.name === 'AbortError') return;
        setNotice($('dec-save-error'), 'Could not open the Save dialog. Please try again.');
        return;
      }
    }
    dec.session = null; // decrypting uses up the opened file
    try {
      const res = await runJob({
        title: 'Decrypting…',
        label: `${meta.name} · ${formatBytes(meta.size)}`,
        begin: (onProgress) => getClient().decrypt(session.jobId, { handle }, { onProgress }),
      });
      resetDecrypt(); // clears the password and key fields
      showDone({
        title: 'File decrypted',
        text: handle ? `Saved as ${handle.name} (${formatBytes(res.bytes)}).` : 'Your decrypted file is ready.',
        res, keyText: '', alg: 0, fileName: meta.name, again: 'decrypt',
      });
    } catch (e) {
      show('decrypt');
      $('dec-opened').hidden = true;
      $('dec-secret-card').hidden = false;
      setNotice($('dec-error'), userMessage(e));
    }
  }

  wireDrop('dec-drop', 'dec-file', chooseDecFile);
  wirePasswordToggle('dec-pw-toggle', ['dec-pw']);
  $('dec-check').addEventListener('click', checkDecrypt);
  $('dec-pw').addEventListener('keydown', (e) => { if (e.key === 'Enter') checkDecrypt(); });
  $('dec-save').addEventListener('click', saveDecrypted);
  $('dec-discard').addEventListener('click', () => { discardSession(); $('dec-opened').hidden = true; $('dec-secret-card').hidden = false; $('dec-pw').value = ''; $('dec-key').value = ''; });
  $('dec-back').addEventListener('click', () => goHome());

  // ================================================================== start
  function goHome() {
    resetEncrypt();
    resetDecrypt();
    leaveDone();
    show('home');
  }

  $('btn-go-encrypt').addEventListener('click', openEncrypt);
  $('btn-go-decrypt').addEventListener('click', openDecrypt);

  // A dropped file that misses the drop zone must not make the browser open it.
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('drop', (e) => e.preventDefault());
  window.addEventListener('unhandledrejection', (e) => {
    console.error(e.reason);
    setNotice($('support-error'), 'Something went wrong. Please reload the page and try again.');
  });

  initThemeToggle(document.getElementById('theme-toggle'));

  // Mobile menu toggle for the glass dock.
  const menuBtn = document.getElementById('menu-toggle');
  const dock = document.querySelector('.dock');
  if (menuBtn && dock) {
    const setOpen = (open) => {
      dock.classList.toggle('menu-open', open);
      menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
      menuBtn.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
      const icon = menuBtn.querySelector('span');
      if (icon) icon.textContent = open ? '✕' : '☰';
    };
    menuBtn.addEventListener('click', () => setOpen(!dock.classList.contains('menu-open')));
    dock.querySelectorAll('.topbar-menu a').forEach((a) => a.addEventListener('click', () => setOpen(false)));
    window.addEventListener('resize', () => { if (window.innerWidth > 760) setOpen(false); });
  }

  checkSupport();
  refreshEncrypt();
}
