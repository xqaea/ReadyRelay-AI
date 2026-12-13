(() => {
  const box = document.querySelector('#rr-queue');
  const form = document.querySelector('#reportForm');
  const offlinePage = !!box?.dataset.offline;
  let owner;
  try {
    if (!box) {
      localStorage.removeItem('rr-owner');
      return;
    }
    owner = box.dataset.owner || localStorage.getItem('rr-owner');
    if (!owner) return;
    localStorage.setItem('rr-owner', owner);
    document.querySelector('.logout-form')?.addEventListener('submit', () => localStorage.removeItem('rr-owner'));
  } catch {
    if (box) {
      box.hidden = false;
      box.textContent = 'Device storage unavailable. Offline saving is disabled.';
    }
    return;
  }
  const prefix = 'rr-outbox:' + owner + ':';
  const keys = () => Object.keys(localStorage).filter(k => k.startsWith(prefix));
  let syncing = false;
  let sending = false;
  function show(message = '', url = '') {
    const pending = keys();
    box.replaceChildren();
    box.hidden = !pending.length && !message && navigator.onLine && !offlinePage;
    if (!navigator.onLine) box.append('Offline. ');
    if (message) box.append(message + ' ');
    if (pending.length) {
      box.append(pending.length + ' awaiting confirmation on this device. ');
      const retry = document.createElement('button');
      retry.type = 'button';
      retry.textContent = 'Retry sync';
      retry.onclick = sync;
      box.append(retry);
      for (const key of pending) {
        const discard = document.createElement('button');
        discard.type = 'button';
        discard.textContent = 'Discard draft ' + key.slice(-5);
        discard.disabled = syncing;
        discard.onclick = () => {
          if (confirm('Delete this local draft? This cannot cancel a report already received.')) {
            localStorage.removeItem(key);
            show();
          }
        };
        box.append(discard);
      }
    }
    if (url) {
      const link = document.createElement('a');
      link.href = url;
      link.textContent = 'View submitted report →';
      box.append(link);
    }
  }
  async function send(data, token) {
    const response = await fetch('/report', {
      method:'POST', body:new URLSearchParams({...data, csrf_token:token}), redirect:'error'
    });
    if (!response.ok) throw Error('Unconfirmed');
    const {url} = await response.json();
    if (!url?.startsWith('/incident/')) throw Error('Unconfirmed');
    return url;
  }
  async function sync() {
    if (syncing || !navigator.onLine || !keys().length) return;
    syncing = true;
    show('Syncing…');
    let url = '';
    try {
      const response = await fetch('/report/session', {cache:'no-store', redirect:'error'});
      const session = await response.json();
      if (session.owner !== owner || !session.token) throw Error('Sign in again');
      for (const key of keys()) {
        const data = JSON.parse(localStorage.getItem(key));
        if (!data) continue;
        url = await send(data, session.token);
        localStorage.removeItem(key);
      }
    } catch {
      // Retain unconfirmed drafts for a same-account retry.
    } finally {
      syncing = false;
      show(keys().length ? 'Sync incomplete. Check your connection and sign in to the original account.' : 'Sync complete.', url);
    }
  }
  if (form) {
    form.hidden = false;
    const submit = form.querySelector('#submitBtn');
    const label = submit.textContent;
    form.addEventListener('submit', async event => {
      event.preventDefault();
      event.stopImmediatePropagation();
      if (sending) return;
      const fields = new FormData(form);
      const data = {owner, submission_key:Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2,'0')).join('')};
      for (const name of ['title','location','description','latitude','longitude']) data[name] = String(fields.get(name) || '').trim();
      if (data.title.length < 4 || data.location.length < 2 || data.description.length < 10) {
        show('Check the title, location and description lengths.');
        return;
      }
      sending = true;
      submit.disabled = true;
      submit.textContent = 'Submitting…';
      try {
        if (navigator.onLine && !offlinePage) {
          try {
            const url = await send(data, fields.get('csrf_token'));
            location.assign(url);
            return;
          } catch { /* Keep the same submission key if the response was lost. */ }
        }
        if (!offlinePage && !confirm('Delivery not confirmed. Save on this device without encryption and automatically retry when connected? Only use a personal device.')) {
          show('Delivery unconfirmed. Check My reports before resubmitting.');
          return;
        }
        localStorage.setItem(prefix + data.submission_key, JSON.stringify(data));
        form.reset();
        form.querySelector('#rr-clear')?.click();
        show('Saved on device, awaiting server confirmation. Keep ReadyRelay open to sync.');
        box.scrollIntoView();
        if (navigator.onLine) sync();
      } catch {
        show('Unable to save on this device. Keep the form open.');
      } finally {
        sending = false;
        submit.disabled = false;
        submit.textContent = label;
      }
    }, true);
  }
  show();
  sync();
  window.addEventListener('online', () => { show(); sync(); });
  window.addEventListener('offline', () => show());
  window.addEventListener('pageshow', () => { if (keys().length) sync(); });
  setInterval(() => { if (keys().length && !document.hidden) sync(); }, 60000);
})();
