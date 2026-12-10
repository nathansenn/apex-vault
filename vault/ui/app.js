'use strict';

// The launch secret is a capability for this tab. Never put it in a request URL.
const byId = id => document.getElementById(id);
const tokenPattern = /^[a-f0-9]{64}$/;
const launchKey = 'apex-vault-client';
const reopen = 'Reopen the private link printed by the local client in your terminal.';
let token = location.hash.slice(1);
if (location.hash) history.replaceState(null, '', location.pathname);
try {
  if (tokenPattern.test(token)) sessionStorage.setItem(launchKey, token);
  else token = sessionStorage.getItem(launchKey) || '';
} catch { /* The original link still works if tab storage is disabled. */ }

const maxBytes = 16 * 1024 * 1024;
const filters = {all: 'All items', file: 'Files', chat: 'Chats'};
const coverage = {text: 'Title and text', title: 'Title only', partial: 'Partial text'};
const dateFormat = new Intl.DateTimeFormat(undefined, {month:'short', day:'numeric', year:'numeric'});
const dialogs = [...document.querySelectorAll('dialog')];
let initialized = false, unlocked = false, busy = false;
let allItems = [], results = null, filter = 'all', selected = null;
let preview = null;
const pageSize = 50;
let statusTimer, idleTimer, deadline = 0;
const channel = typeof BroadcastChannel === 'function' ? new BroadcastChannel('vault-lock') : null;
const dialog = () => dialogs.find(d => d.open);

function icon(name) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.classList.add('icon');
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS(ns, 'use');
  use.setAttribute('href', '#i-' + name);
  svg.append(use);
  return svg;
}

function notify(text, keep = false) {
  clearTimeout(statusTimer);
  byId('status').textContent = text;
  if (!keep) statusTimer = setTimeout(() => { byId('status').textContent = ''; }, 4200);
}

function resetIdle() {
  clearTimeout(idleTimer);
  deadline = Date.now() + 15 * 60 * 1000;
  idleTimer = setTimeout(checkIdle, 15 * 60 * 1000);
}

function checkIdle() {
  if (!unlocked || Date.now() < deadline) return;
  lock();
}

async function api(path, {json, form, method, binary = false} = {}) {
  if (!tokenPattern.test(token)) throw new Error(reopen);
  const headers = {'X-Vault-Client': token};
  if (json) headers['Content-Type'] = 'application/json';
  const controller = new AbortController();
  const timeout = path.startsWith('/import/') ? 600000 : path === '/state' ? 8000 : 120000;
  const timer = setTimeout(() => controller.abort(), timeout);
  try {
    const response = await fetch('/local' + path, {
      headers, method: method || (json || form ? 'POST' : 'GET'),
      body: json ? JSON.stringify(json) : form,
      cache: 'no-store', mode: 'same-origin', redirect: 'error', credentials: 'omit',
      signal: controller.signal
    });
    if (!response.ok) {
      const error = await response.json().catch(() => ({}));
      if (response.status === 403) throw new Error(reopen);
      if (response.status === 423) {
        locked(true);
        throw new Error('The vault locked. Enter your passphrase to continue.');
      }
      throw new Error(typeof error.detail === 'string' ? error.detail : 'The local client returned an error (' + response.status + ').');
    }
    if (unlocked && path !== '/state') resetIdle();
    if (binary) return await response.blob();
    if (response.status === 204) return {};
    return await response.json();
  } catch (err) {
    if (controller.signal.aborted) throw new Error('Request timed out. Refresh the vault before retrying a change.');
    if (err instanceof TypeError) throw new Error('Cannot reach the local client. Check that it is running and reopen its private link.');
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

function showError(message) {
  if (!byId('connecting').hidden) {
    byId('connecting').querySelector('p').textContent = message;
    byId('retry').hidden = false;
  } else if (!byId('pairing').hidden) byId('pairing-error').textContent = message;
  else if (dialog()) dialog().querySelector('.error').textContent = message;
  else byId(unlocked ? 'problem' : 'credentials-error').textContent = message;
}

async function run(label, task) {
  if (busy) return;
  busy = true;
  document.body.setAttribute('aria-busy', 'true');
  document.querySelectorAll('.error').forEach(el => { el.textContent = ''; });
  const previous = document.activeElement;
  const modal = dialog();
  const progress = modal?.querySelector('.busy-msg');
  if (progress) progress.textContent = label;
  else notify(label, true);
  const buttons = [...document.querySelectorAll('button:not([disabled]):not(#lock):not(#import-lock)')];
  byId('import-fields').disabled = true;
  byId('server').readOnly = byId('cloud-token').readOnly = true;
  buttons.forEach(button => { button.disabled = true; });
  try {
    const success = await task();
    notify(success || '');
  } catch (err) {
    notify('');
    showError(err.message);
  } finally {
    if (progress) progress.textContent = '';
    buttons.forEach(button => { button.disabled = false; });
    byId('import-fields').disabled = false;
    byId('server').readOnly = byId('cloud-token').readOnly = false;
    if (preview) displayBudget();
    if (document.activeElement === document.body) {
      if (previous?.isConnected) previous.focus({preventScroll:true});
      if (document.activeElement === document.body && unlocked) byId('query').focus({preventScroll:true});
    }
    document.body.removeAttribute('aria-busy');
    busy = false;
    if (unlocked && deadline <= Date.now()) checkIdle();
  }
}

function reveal(show) {
  byId('pass').type = byId('confirm').type = show ? 'text' : 'password';
  byId('show-pass').setAttribute('aria-pressed', String(show));
  byId('show-pass').replaceChildren(icon(show ? 'hide' : 'eye'));
}

function clearDialog() {
  selected = null;
  clearImport();
  byId('chat-form').reset();
  for (const id of ['transcript','metadata','detail-title','target']) byId(id).textContent = '';
  dialogs.forEach(el => { el.querySelector('.error').textContent = ''; });
}

function locked(exists) {
  unlocked = false;
  initialized = exists;
  clearTimeout(idleTimer);
  allItems = [];
  results = null;
  filter = 'all';
  dialog()?.close();
  clearDialog();
  byId('rows').replaceChildren();
  byId('matches').textContent = '';
  byId('query').value = byId('files').value = '';
  byId('problem').textContent = '';
  byId('drop').hidden = byId('content').hidden = byId('empty').hidden = byId('banner').hidden = true;
  byId('vault').hidden = byId('lock').hidden = byId('connecting').hidden = true;
  clearPairing();
  byId('credentials').hidden = byId('gateway').hidden = false;
  byId('credentials').reset();
  byId('credentials-error').textContent = '';
  document.querySelectorAll('.filter span').forEach(count => { count.textContent = ''; });
  reveal(false);
  byId('mode').textContent = exists ? 'Vault locked' : 'First use';
  byId('welcome').textContent = exists ? 'Unlock your vault' : 'Create your vault';
  byId('subtitle').textContent = exists
    ? 'Enter your passphrase to unlock your key on this device. The vault locks after 15 minutes of inactivity.'
    : 'Your device encrypts your files and chats before sending them to storage.';
  byId('pass').autocomplete = exists ? 'current-password' : 'new-password';
  byId('pass').placeholder = exists ? 'Enter your passphrase' : 'At least 14 characters';
  byId('confirm-wrap').hidden = byId('confirm').disabled = exists;
  byId('enter').textContent = exists ? 'Unlock vault' : 'Create vault';
  byId('pass').focus({preventScroll:true});
}

async function enter(created) {
  initialized = unlocked = true;
  clearPairing();
  resetIdle();
  byId('credentials').reset();
  reveal(false);
  byId('gateway').hidden = byId('connecting').hidden = true;
  byId('vault').hidden = byId('lock').hidden = false;
  byId('banner').hidden = !created;
  byId('query').focus({preventScroll:true});
  await load();
}

async function connect() {
  byId('retry').hidden = true;
  await run('Connecting…', async () => {
    await presentState(await api('/state'));
  });
}

function lock() {
  if (!unlocked) return;
  locked(true);
  channel?.postMessage('lock');
  if (busy) {
    api('/lock', {method:'POST'}).catch(() => {
      showError('Lock not confirmed. Stop the local client.');
    });
    return;
  }
  run('Locking vault…', async () => {
    try { await api('/lock', {method: 'POST'}); }
    catch (err) { throw new Error('Lock not confirmed. Stop the local client. ' + err.message); }
  });
}

if (channel) channel.onmessage = event => {
  if (event.data === 'lock' && unlocked) locked(true);
};
byId('lock').onclick = byId('import-lock').onclick = lock;
byId('retry').onclick = connect;
byId('show-pass').onclick = () => reveal(byId('pass').type === 'password');
byId('credentials').onsubmit = event => {
  event.preventDefault();
  const passphrase = byId('pass').value;
  const length = passphrase.length > 1024 ? 513 : [...passphrase].length;
  if (length < 14 || length > 512) return showError('Use a passphrase of 14–512 characters.');
  if (!initialized && passphrase !== byId('confirm').value) return showError('The passphrases do not match.');
  const create = !initialized;
  run(create ? 'Creating keys…' : 'Unlocking…', async () => {
    const state = await api(create ? '/create' : '/unlock', {json:{passphrase}});
    if (!state.unlocked) return locked(state.initialized);
    await enter(create);
  });
};

function size(bytes) {
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KiB';
  return (bytes / 1048576).toFixed(1) + ' MiB';
}

function typeIcon(item) {
  if (item.kind === 'chat') return 'chat';
  if (/\.(png|jpe?g|gif|webp|svg|avif|heic)$/i.test(item.title)) return 'image';
  if (/\.(py|js|ts|css|json|xml|jsx|tsx|html|cpp|rs|go|sql)$/i.test(item.title)) return 'code';
  return 'file';
}

function action(name, label, item, callback) {
  const button = document.createElement('button');
  button.className = 'plain';
  button.append(icon(name));
  button.title = label;
  button.setAttribute('aria-label', label + ' ' + item.title);
  button.onclick = () => callback(item);
  return button;
}

function row(item) {
  const tr = document.createElement('tr');
  const button = document.createElement('button');
  const badge = document.createElement('span');
  const type = typeIcon(item);
  badge.className = 'badge ' + type;
  badge.append(icon(type));
  const title = document.createElement('bdi');
  title.textContent = item.title;
  button.append(badge, title);
  button.title = item.title;
  button.setAttribute('aria-label', 'Open ' + item.kind + ' ' + item.title);
  button.onclick = () => openItem(item);
  tr.insertCell().append(button);
  for (const [name, text] of [['scope',coverage[item.scope]], ['date',dateFormat.format(new Date(item.created))], ['bytes',size(item.size)]]) {
    const cell = tr.insertCell();
    cell.className = name;
    cell.textContent = text;
  }
  const tools = tr.insertCell();
  tools.className = 'tools';
  tools.append(action('download', 'Download', item, download), action('trash', 'Delete', item, confirmDelete));
  return tr;
}

function render() {
  if (!unlocked) return;
  const source = results ? results.items : allItems;
  for (const button of document.querySelectorAll('.filter')) {
    const kind = button.dataset.kind;
    button.setAttribute('aria-pressed', String(kind === filter));
    button.querySelector('span').textContent = source.filter(item => kind === 'all' || item.kind === kind).length;
  }
  const items = source.filter(item => filter === 'all' || item.kind === filter);
  items.sort((a,b) => Date.parse(b.created) - Date.parse(a.created));
  byId('view-label').textContent = filters[filter];
  byId('content').hidden = !items.length;
  byId('empty').hidden = !!items.length;
  byId('rows').replaceChildren(...items.map(row));
  byId('search-meta').hidden = !results;
  byId('clear').hidden = !byId('query').value && !results;
  byId('matches').textContent = results
    ? items.length + (items.length === 1 ? ' match' : ' matches') + ' for “' + results.query + '” · ' + Math.round(results.elapsed_ms) + ' ms'
    : '';
  if (!items.length) {
    byId('empty-title').textContent = results ? 'No matching items' : {
      all:'Your vault is empty', file:'No files yet', chat:'No chats yet'
    }[filter];
    byId('empty-body').textContent = results
      ? 'Try fewer words or a different filter. Binary files are searchable by title only.'
      : filter === 'chat' ? 'Choose Import chats to preview an export, or Save chat to paste a transcript.'
      : filter === 'all' ? 'Import a chat export, paste a transcript or drop files here. Your device encrypts each item before upload.'
      : 'Drop files here or choose Add files. Each file can be up to 16 MiB. Search covers titles and UTF-8 text.';
  }
}

async function load(query = '') {
  const data = query ? await api('/search', {json:{query}}) : await api('/items');
  if (!unlocked) return;
  if (query) results = {...data, query};
  else {
    results = null;
    allItems = data.items;
    byId('query').value = '';
  }
  render();
}

function search(query) {
  run(query ? 'Searching encrypted indexes…' : 'Loading vault…', () => load(query));
}
byId('find').onsubmit = event => { event.preventDefault(); search(byId('query').value.trim()); };
byId('query').oninput = () => { byId('clear').hidden = !byId('query').value && !results; };
byId('refresh').onclick = () => search(results?.query || '');
byId('clear').onclick = byId('dismiss-search').onclick = () => {
  byId('query').value = '';
  byId('query').focus();
  search('');
};
document.querySelectorAll('.filter').forEach(button => {
  button.onclick = () => { filter = button.dataset.kind; render(); };
});

function revealAdded(kind) {
  if (filter !== kind) filter = 'all';
  results = null;
  byId('query').value = '';
  render();
}

function addFiles(files) {
  if (!files.length || !unlocked || busy || dialog()) return;
  run('Encrypting files…', async () => {
    let saved = 0;
    for (const file of files) {
      try {
        if (file.size > maxBytes) throw new Error('Each file must be 16 MiB or smaller.');
        if ([...file.name].length > 255) throw new Error('Use a filename of up to 255 characters.');
        notify('Encrypting file ' + (saved + 1) + ' of ' + files.length + '…', true);
        const form = new FormData();
        form.append('file', file);
        const item = await api('/file', {form});
        if (!unlocked) return;
        allItems.unshift(item);
        saved++;
        revealAdded('file');
      } catch (err) {
        if (!unlocked) throw err;
        throw new Error('Saved ' + saved + ' of ' + files.length + '. Stopped at “' + file.name + '”. ' + err.message);
      }
    }
    return saved === 1 ? 'File saved.' : saved + ' files saved.';
  });
}
byId('upload').onclick = () => byId('files').click();
byId('files').onchange = event => {
  addFiles([...event.target.files]);
  event.target.value = '';
};
document.addEventListener('dragover', event => {
  event.preventDefault();
  byId('drop').hidden = !unlocked || busy || !!dialog() || !event.dataTransfer.types.includes('Files');
});
document.addEventListener('dragleave', event => { if (!event.relatedTarget) byId('drop').hidden = true; });
document.addEventListener('drop', event => {
  event.preventDefault();
  byId('drop').hidden = true;
  addFiles([...event.dataTransfer.files]);
});

for (const modal of dialogs) {
  const msg = document.createElement('div');
  msg.className = 'busy-msg';
  msg.setAttribute('role','status');
  modal.append(msg);
  modal.addEventListener('cancel', event => { if (busy) event.preventDefault(); });
  modal.addEventListener('close', clearDialog);
  modal.querySelectorAll('.close').forEach(button => { button.onclick = () => modal.close(); });
}
byId('new-chat').onclick = () => { byId('editor').showModal(); byId('chat-title').focus(); };
byId('chat-form').onsubmit = event => {
  event.preventDefault();
  const title = byId('chat-title').value.trim();
  const body = byId('body').value;
  if (!title || title.length > 510 || [...title].length > 255) return showError('Use a title of 1–255 characters.');
  if (!body.trim() || new Blob([body]).size > maxBytes) return showError('Enter a transcript of up to 16 MiB.');
  run('Encrypting chat…', async () => {
    const item = await api('/chat', {json:{title,body}});
    if (!unlocked) return;
    allItems.unshift(item);
    byId('editor').close();
    revealAdded('chat');
    return 'Chat saved.';
  });
};

const itemPath = item => '/items/' + encodeURIComponent(item.id);
function openItem(item) {
  selected = item;
  byId('detail-title').textContent = item.title;
  byId('metadata').textContent = [
    item.kind === 'chat' ? 'Chat' : 'File', size(item.size), dateFormat.format(new Date(item.created)),
    coverage[item.scope], item.terms.toLocaleString() + ' indexed words'
  ].join(' · ') + (item.scope === 'partial' ? '\nSome words were omitted. Each index holds up to 16,384 distinct words, subject to text length limits.' : '');
  byId('transcript').hidden = item.kind !== 'chat';
  byId('transcript').textContent = '';
  byId('details').showModal();
  if (item.kind === 'chat') run('Opening chat…', async () => {
    const text = await (await api(itemPath(item), {binary:true})).text();
    if (unlocked && selected === item) byId('transcript').textContent = text;
  });
}

function saveAs(content, name) {
  // Never preview untrusted files as same-origin HTML or SVG.
  const url = URL.createObjectURL(new Blob([content], {type:'application/octet-stream'}));
  const a = document.createElement('a');
  a.href = url;
  a.download = name.replace(/[\\/\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g, '_');
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
function download(item) {
  run('Preparing download…', async () => {
    const blob = await api(itemPath(item), {binary:true});
    if (unlocked) saveAs(blob, item.title + (item.kind === 'chat' ? '.txt' : ''));
  });
}
byId('take').onclick = () => download(selected);
byId('backup').onclick = byId('backup-now').onclick = () => {
  run('Preparing encrypted key…', async () => {
    const key = await api('/backup', {binary:true});
    if (!unlocked) return;
    saveAs(key, 'apex-vault.key');
    byId('banner').hidden = true;
    return 'Keep the encrypted key separate from your passphrase.';
  });
};

function confirmDelete(item) {
  selected = item;
  byId('target').textContent = item.title;
  byId('remove').showModal();
}
byId('delete').onclick = () => {
  const item = selected;
  run('Deleting item…', async () => {
    await api(itemPath(item), {method:'DELETE'});
    if (!unlocked) return;
    allItems = allItems.filter(other => other.id !== item.id);
    if (results) results.items = results.items.filter(other => other.id !== item.id);
    byId('remove').close();
    render();
    return 'Item deleted.';
  });
};

document.addEventListener('visibilitychange', () => {
  if (!document.hidden) checkIdle();
});
window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });

// The connection file and cloud secret stay in the form until explicit pairing.
// Only the local, per-launch capability above is retained for a tab reload.
function clearPairing() {
  byId('pairing').reset();
  byId('pairing').hidden = byId('pairing-destination').hidden = true;
  byId('pairing-error').textContent = byId('pairing-origin').textContent = '';
}

async function presentState(state) {
  if (state.needs_setup) {
    byId('connecting').hidden = byId('credentials').hidden = true;
    byId('gateway').hidden = byId('pairing').hidden = false;
    return;
  }
  const url = new URL(state.server);
  const local = ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname);
  byId('storage-mode').textContent = local ? 'Local storage' : 'Cloud storage';
  byId('storage-origin').textContent = byId('import-destination').textContent = url.host;
  byId('storage-origin').hidden = false;
  if (state.unlocked) await enter(false);
  else locked(state.initialized);
}

function httpsOrigin(value) {
  if (typeof value === 'string' && /^https:\/\/[^/\\?#@%\s]+\/?$/i.test(value.trim())) {
    try { return new URL(value.trim()).origin; } catch { /* Show a local validation error. */ }
  }
  throw new Error('Enter an HTTPS server address without a path, password or query.');
}

function previewDestination() {
  byId('pairing-origin').textContent = '';
  byId('pairing-destination').hidden = true;
  try {
    byId('pairing-origin').textContent = httpsOrigin(byId('server').value);
    byId('pairing-destination').hidden = false;
  } catch { /* The address may still be incomplete. */ }
}

byId('server').oninput = previewDestination;
byId('choose-connection').onclick = () => byId('connection-file').click();
byId('connection-file').onchange = event => {
  const [file] = event.target.files;
  event.target.value = '';
  if (!file || busy) return;
  byId('server').value = byId('cloud-token').value = '';
  previewDestination();
  run('Reading connection file…', async () => {
    if (file.size > 65536) throw new Error('Choose the small, private connection file from your server setup.');
    let input;
    try { input = JSON.parse(await file.text()); }
    catch { throw new Error('Choose a connection file containing valid JSON.'); }
    const server = httpsOrigin(input?.server);
    if (typeof input.token !== 'string' || !tokenPattern.test(input.token)) {
      throw new Error('This file is missing a valid connection secret.');
    }
    byId('server').value = server;
    byId('cloud-token').value = input.token;
    previewDestination();
  });
};
byId('pairing').onsubmit = event => event.preventDefault();
byId('connect').onclick = () => {
  if (!byId('pairing').reportValidity()) return;
  run('Connecting to storage…', async () => {
    const server = httpsOrigin(byId('server').value);
    const secret = byId('cloud-token').value.trim();
    if (!tokenPattern.test(secret)) throw new Error('Enter a 64-character secret using digits and lowercase letters a–f.');
    if (byId('pairing-origin').textContent !== server) {
      previewDestination();
      throw new Error('Check the destination and choose Connect again.');
    }
    const state = await api('/connect', {json:{server,token:secret}});
    await presentState(state);
  });
};

// Preview text is inserted only as text nodes. The local server verifies the
// byte digest and the chosen indices again before encrypting any records.
function clearImport() {
  preview = null;
  byId('import-file').value = byId('filter-chats').value = '';
  byId('preview').hidden = byId('import-commit').hidden = byId('import-commit').disabled = true;
  byId('import-intro').hidden = false;
  byId('import-list').replaceChildren();
  byId('block-usage').value = 0;
  for (const id of ['selection-count','block-count','budget-hint','import-name','page-num']) byId(id).textContent = '';
}

function displayBudget() {
  if (!preview) return;
  const {selected, available, items} = preview;
  let blocks = 0, partial = 0;
  for (const index of selected) {
    const item = preview.byIndex.get(index);
    blocks += item.blocks;
    if (item.scope === 'partial') partial++;
  }
  const over = blocks > available;
  byId('selection-count').textContent = selected.size + ' of ' + items.length + ' selected';
  byId('block-count').textContent = blocks + ' of ' + available + ' free index blocks';
  byId('block-usage').max = Math.max(1, available);
  byId('block-usage').value = blocks;
  byId('budget').classList.toggle('over', over);
  byId('budget-hint').textContent = !available
    ? 'Your index is full. Free some space before importing.'
    : over ? 'Select fewer chats to fit the available index space.'
    : partial ? 'Some words in chats marked Partial will be excluded from search. The full transcripts will be saved.'
    : 'Longer conversations can require more search index blocks.';
  byId('import-commit').disabled = !selected.size || over;
  byId('previous').disabled = preview.page === 0;
  byId('next').disabled = (preview.page + 1) * pageSize >= preview.visible.length;
  byId('select-all').disabled = !preview.visible.length;
  byId('select-none').disabled = !selected.size;
}

function displayPage() {
  const {visible, page, selected} = preview;
  const start = page * pageSize;
  const group = byId('import-list');
  group.replaceChildren();
  group.scrollTop = 0;
  for (const item of visible.slice(start, start + pageSize)) {
    const label = document.createElement('label');
    const check = document.createElement('input');
    check.type = 'checkbox';
    check.checked = selected.has(item.index);
    check.value = String(item.index);
    const title = document.createElement('bdi');
    title.textContent = item.title;
    const meta = document.createElement('small');
    meta.textContent = (item.scope === 'partial' ? 'Partial · ' : '') + size(item.size) + ' · ' +
      item.blocks + (item.blocks === 1 ? ' block' : ' blocks');
    label.append(check, title, meta);
    group.append(label);
  }
  if (!visible.length) {
    const msg = document.createElement('p');
    msg.textContent = preview.items.length ? 'No titles match this filter.' : 'No chats found. Choose another export.';
    group.append(msg);
  }
  byId('pages').hidden = visible.length <= pageSize;
  byId('page-num').textContent = (start + 1) + '–' + Math.min(start + pageSize, visible.length) + ' of ' + visible.length;
  byId('select-all').textContent = byId('filter-chats').value.trim() ? 'Select matches' : 'Select all';
  displayBudget();
}

byId('import-chats').onclick = () => {
  clearImport();
  byId('importer').showModal();
};
byId('choose-import').onclick = byId('change-import').onclick = () => byId('import-file').click();
byId('import-file').onchange = event => {
  const [file] = event.target.files;
  if (!file || busy || !unlocked) return;
  clearImport();
  run('Preparing local preview…', async () => {
    if (!/\.(zip|json|txt|md)$/i.test(file.name)) throw new Error('Choose a ZIP, JSON, TXT or MD file.');
    if (file.size > 64 * 1024 * 1024) throw new Error('This export exceeds 64 MiB. Try a smaller conversations JSON file.');
    const form = new FormData();
    form.append('file', file);
    const data = await api('/import/preview', {form});
    if (!unlocked || !byId('importer').open) return;
    preview = {
      file, digest:data.digest, available:data.available, items:data.items, visible:data.items,
      byIndex:new Map(data.items.map(item => [item.index,item])), selected:new Set(), page:0
    };
    byId('import-name').textContent = file.name;
    byId('import-intro').hidden = true;
    byId('preview').hidden = byId('import-commit').hidden = false;
    displayPage();
  });
};

byId('import-list').onchange = event => {
  if (!preview || busy) return;
  const index = Number(event.target.value);
  if (event.target.checked) preview.selected.add(index);
  else preview.selected.delete(index);
  displayBudget();
};
byId('filter-chats').oninput = event => {
  const term = event.target.value.trim().toLocaleLowerCase();
  preview.visible = preview.items.filter(item => item.title.toLocaleLowerCase().includes(term));
  preview.page = 0;
  displayPage();
};
byId('select-all').onclick = () => {
  for (const item of preview.visible) preview.selected.add(item.index);
  displayPage();
};
byId('select-none').onclick = () => { preview.selected.clear(); displayPage(); };
byId('previous').onclick = () => { preview.page--; displayPage(); };
byId('next').onclick = () => { preview.page++; displayPage(); };
byId('import-commit').onclick = () => {
  if (!unlocked || !preview || !preview.selected.size || byId('import-commit').disabled) return;
  run('Encrypting and uploading chats…', async () => {
    const form = new FormData();
    form.append('file', preview.file);
    form.append('digest', preview.digest);
    form.append('selected', JSON.stringify([...preview.selected].sort((a,b) => a-b)));
    let data;
    try { data = await api('/import/commit', {form}); }
    catch (err) {
      clearImport();
      if (!unlocked) throw err;
      throw new Error(err.message + ' Refresh the vault and preview the export again before retrying.');
    }
    if (!unlocked) return;
    const summary = 'Imported ' + data.saved + (data.saved === 1 ? ' chat.' : ' chats.');
    let warning = data.error || '';
    // Keep the modal active until the fresh catalog is ready. Closing it
    // earlier lets the refresh overwrite a newly submitted search.
    filter = 'chat';
    try { await load(); }
    catch (err) {
      if (!unlocked) return;
      allItems.unshift(...data.items);
      revealAdded('chat');
      warning += ' ' + err.message;
    }
    if (!unlocked) return;
    clearImport();
    byId('importer').close();
    if (warning) showError(summary + ' ' + warning.trim());
    else return summary;
  });
};

window.addEventListener('pagehide', () => {
  clearPairing();
  clearImport();
  byId('credentials').reset();
});
connect();
