(() => {
  'use strict';

  const EMBED_HOST = 'https://www.youtube-nocookie.com';
  const ID_RE = /^[A-Za-z0-9_-]{11}$/;
  const LIST_RE = /^[A-Za-z0-9_-]{10,64}$/;
  const SHARE_PREFIX = 's=';
  const KDF_ITERATIONS = 600000;
  const MIN_PASSWORD = 8;

  const $ = (id) => document.getElementById(id);
  const form = $('form');
  const input = $('url');
  const errorEl = $('error');
  const wrap = $('player-wrap');
  const frameBox = $('frame');

  // The video currently playing. Kept only in this closure, never in the DOM text, URL or storage.
  let current = null;

  // ---------- Link parsing ----------

  // "1h2m3s", "90s", "90" -> seconds
  function parseTime(t) {
    if (!t) return 0;
    if (/^\d+$/.test(t)) return parseInt(t, 10);
    const m = /^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/.exec(t);
    if (!m) return 0;
    return (+(m[1] || 0)) * 3600 + (+(m[2] || 0)) * 60 + (+(m[3] || 0));
  }

  // Accepts any common YouTube URL form or a bare 11-character video ID.
  // Only the video ID, start time and playlist are kept; tracking params like ?si= are dropped.
  function parse(raw) {
    const s = (raw || '').trim();
    if (!s) return null;
    if (ID_RE.test(s)) return { id: s, start: 0, list: null };

    let url;
    try {
      url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : 'https://' + s);
    } catch {
      return null;
    }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;

    const host = url.hostname.replace(/^(www|m|music)\./, '');
    const parts = url.pathname.split('/').filter(Boolean);
    const q = url.searchParams;
    const hashParams = new URLSearchParams(url.hash.slice(1));
    const start = parseTime(q.get('t') || q.get('start') || hashParams.get('t'));
    const list = LIST_RE.test(q.get('list') || '') ? q.get('list') : null;

    let id = null;
    if (host === 'youtu.be') {
      id = parts[0];
    } else if (/^(youtube|youtube-nocookie)\.com$/.test(host)) {
      if (parts[0] === 'watch') id = q.get('v');
      else if (['embed', 'shorts', 'live', 'v', 'e'].includes(parts[0])) id = parts[1];
      else if (parts[0] === 'playlist' && list) return { id: null, start: 0, list };
      else id = q.get('v');
    } else {
      return null;
    }

    if (id && ID_RE.test(id)) return { id, start, list };
    if (list) return { id: null, start: 0, list };
    return null;
  }

  // Re-validate anything that came from outside (e.g. a decrypted share link).
  function sanitize(v) {
    if (!v || typeof v !== 'object') return null;
    const id = typeof v.id === 'string' && ID_RE.test(v.id) ? v.id : null;
    const list = typeof v.list === 'string' && LIST_RE.test(v.list) ? v.list : null;
    const start = Number.isInteger(v.start) && v.start > 0 && v.start < 1e6 ? v.start : 0;
    return id || list ? { id, start, list } : null;
  }

  function embedUrl({ id, start, list }, autoplay) {
    const p = new URLSearchParams({ rel: '0', playsinline: '1', modestbranding: '1' });
    if (autoplay) p.set('autoplay', '1');
    if (start) p.set('start', String(start));
    if (list) p.set('list', list);
    const path = id ? '/embed/' + id : '/embed/videoseries';
    return EMBED_HOST + path + '?' + p.toString();
  }

  // ---------- Player ----------

  function show(el, msg) {
    el.textContent = msg || '';
    el.hidden = !msg;
  }

  function clearTimings() {
    // Don't leave the player URL sitting in the page's performance log.
    try { performance.clearResourceTimings(); } catch { /* not supported */ }
  }

  function play(video, autoplay = true) {
    show(errorEl, '');
    current = video;
    const iframe = document.createElement('iframe');
    // Chromium: isolate the frame from all existing cookies/storage, with throwaway storage.
    iframe.setAttribute('credentialless', '');
    iframe.title = 'Video player';
    iframe.allow = 'autoplay; encrypted-media; picture-in-picture; fullscreen';
    iframe.allowFullscreen = true;
    // YouTube needs a referrer for embeds (no-referrer gives "Error 153"); send only this site's origin.
    iframe.referrerPolicy = 'strict-origin-when-cross-origin';
    iframe.src = embedUrl(video, autoplay);
    iframe.addEventListener('load', clearTimings);
    frameBox.replaceChildren(iframe);
    wrap.hidden = false;
    resetShare();
    // Don't leave the link sitting in the input box.
    input.value = '';
    input.blur();
  }

  function stop() {
    current = null;
    frameBox.replaceChildren();
    wrap.hidden = true;
    resetShare();
    clearTimings();
  }

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const video = parse(input.value);
    if (!video) {
      show(errorEl, 'That doesn’t look like a YouTube link.');
      return;
    }
    play(video);
  });

  $('clear').addEventListener('click', () => {
    stop();
    input.focus();
  });

  // Remove the player when leaving, so it isn't kept in the back/forward cache.
  window.addEventListener('pagehide', stop);

  // ---------- Encrypted share links ----------
  // Format: #s=<base64url(version | salt[16] | iv[12] | AES-256-GCM ciphertext)>
  // Key = PBKDF2-SHA-256(password, salt, 600k iterations). The fragment is never sent to a server.

  const b64u = {
    enc(bytes) {
      let s = '';
      for (const b of bytes) s += String.fromCharCode(b);
      return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    },
    dec(str) {
      const s = atob(str.replace(/-/g, '+').replace(/_/g, '/'));
      return Uint8Array.from(s, (c) => c.charCodeAt(0));
    },
  };

  async function deriveKey(password, salt) {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: KDF_ITERATIONS, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  async function encrypt(video, password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveKey(password, salt);
    // Pad so the ciphertext length doesn't reveal whether it's a video, playlist or has a timestamp.
    const json = JSON.stringify({ id: video.id, start: video.start || 0, list: video.list });
    const padded = new TextEncoder().encode(json.padEnd(128, ' '));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, padded));
    const out = new Uint8Array(1 + 16 + 12 + ct.length);
    out[0] = 1;
    out.set(salt, 1);
    out.set(iv, 17);
    out.set(ct, 29);
    return b64u.enc(out);
  }

  async function decrypt(token, password) {
    const data = b64u.dec(token);
    if (data[0] !== 1 || data.length < 29 + 16) throw new Error('bad format');
    const key = await deriveKey(password, data.slice(1, 17));
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.slice(17, 29) }, key, data.slice(29));
    return sanitize(JSON.parse(new TextDecoder().decode(pt)));
  }

  const shareBox = $('share');
  const shareErr = $('share-error');
  const shareOut = $('share-out');
  const shareLink = $('share-link');
  const sharePass = $('share-pass');

  function resetShare() {
    shareBox.hidden = true;
    shareOut.hidden = true;
    shareLink.value = '';
    sharePass.value = '';
    show(shareErr, '');
  }

  $('share-toggle').addEventListener('click', () => {
    const opening = shareBox.hidden;
    resetShare();
    shareBox.hidden = !opening;
    if (opening) sharePass.focus();
  });

  $('share-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!current) return;
    const pw = sharePass.value;
    if (pw.length < MIN_PASSWORD) {
      show(shareErr, `Use at least ${MIN_PASSWORD} characters. Longer is safer.`);
      return;
    }
    const btn = $('share-btn');
    btn.disabled = true;
    try {
      const token = await encrypt(current, pw);
      shareLink.value = location.origin + location.pathname + '#' + SHARE_PREFIX + token;
      shareOut.hidden = false;
      show(shareErr, '');
    } catch {
      show(shareErr, 'Couldn’t create the link in this browser.');
    } finally {
      sharePass.value = '';
      btn.disabled = false;
    }
  });

  $('share-copy').addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    try {
      await navigator.clipboard.writeText(shareLink.value);
      btn.textContent = 'Copied!';
    } catch {
      shareLink.select();
      btn.textContent = 'Press Ctrl/⌘+C';
    }
    setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
  });

  // Opening a share link: take the token, then wipe it from the address bar and history entry.
  function readShareToken() {
    const h = location.hash.slice(1);
    if (h) history.replaceState(null, '', location.pathname + location.search);
    return h.startsWith(SHARE_PREFIX) && /^[A-Za-z0-9_-]+$/.test(h.slice(2)) ? h.slice(2) : null;
  }

  let pendingToken = readShareToken();
  if (pendingToken) {
    $('unlock').hidden = false;
    $('unlock-pass').focus();
  }

  $('unlock-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const passEl = $('unlock-pass');
    const btn = $('unlock-btn');
    const err = $('unlock-error');
    btn.disabled = true;
    btn.textContent = 'Unlocking…';
    try {
      const video = await decrypt(pendingToken, passEl.value);
      if (!video) throw new Error('invalid');
      pendingToken = null;
      $('unlock').hidden = true;
      play(video, false);
    } catch {
      show(err, 'Wrong password, or the link is damaged.');
    } finally {
      passEl.value = '';
      btn.disabled = false;
      btn.textContent = 'Unlock';
    }
  });
})();
