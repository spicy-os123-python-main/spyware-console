'use strict';

(() => {
  const ROUTES = ['overview', 'alerts', 'controls', 'activity', 'device'];
  const state = {
    view: 'overview',
    csrf: null,
    bot: {},
    config: {},
    prefs: { notify_dm: true, notify_mention: true, notify_keyword: true, keywords: [] },
    push: { devices: 0, public_key: '' },
    security: { totp_enabled: false },
    alerts: [],
    logs: [],
    serverTime: 0,
    stateAt: performance.now(),
    dirty: { prefs: false, farm: false, casino: false, afk: false },
    stream: null,
    streamFailures: 0,
    streamOpenedBefore: false,
    logPaused: false,
    logFilter: 'all',
    installPrompt: null,
    pushSupported: false,
    pushSubscribed: false,
    pushBusy: false,
    swRegistration: null,
    totpSetup: null,
    isiOS: false,
    booted: false
  };

  const $ = (id) => document.getElementById(id);

  /* --------------------------------------------------------------- helpers */
  function pad2(value) {
    return String(value).padStart(2, '0');
  }

  function nowServer() {
    return state.serverTime + (performance.now() - state.stateAt) / 1000;
  }

  function formatDuration(totalSeconds) {
    const total = Math.max(0, Math.floor(totalSeconds));
    const days = Math.floor(total / 86400);
    const hours = Math.floor((total % 86400) / 3600);
    const minutes = Math.floor((total % 3600) / 60);
    const seconds = total % 60;
    if (days > 0) return `${days}d ${pad2(hours)}h`;
    if (hours > 0) return `${hours}h ${pad2(minutes)}m ${pad2(seconds)}s`;
    if (minutes > 0) return `${minutes}m ${pad2(seconds)}s`;
    return `${seconds}s`;
  }

  function relativeTime(ts) {
    if (!ts) return '–';
    const diff = Math.max(0, nowServer() - ts);
    if (diff < 5) return 'just now';
    if (diff < 60) return `${Math.floor(diff)}s ago`;
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    const date = new Date(ts * 1000);
    return `${date.getDate()} ${date.toLocaleString('en-GB', { month: 'short' })} · ${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
  }

  function kindLabel(kind) {
    if (kind === 'dm') return 'DM';
    if (kind === 'mention') return 'Mention';
    if (kind === 'keyword') return 'Keyword';
    if (kind === 'test') return 'Test';
    return 'Signal';
  }

  function tagClass(kind) {
    if (['dm', 'mention', 'keyword', 'test'].includes(kind)) return kind;
    return 'test';
  }

  function levelClass(level) {
    const value = String(level || '').toLowerCase();
    return ['system', 'command', 'farm', 'casino', 'error', 'success', 'info'].includes(value)
      ? `lvl--${value}`
      : 'lvl--info';
  }

  function setMsg(element, text, kind) {
    if (!element) return;
    element.textContent = text || '';
    element.classList.toggle('is-error', kind === 'error');
    element.classList.toggle('is-ok', kind === 'ok');
  }

  function setBusy(button, busy) {
    if (!button) return;
    button.disabled = !!busy;
  }

  let toastTimer = null;
  function toast(message, isError) {
    const element = $('toast');
    if (!element) return;
    element.textContent = message;
    element.classList.toggle('is-error', !!isError);
    element.classList.add('is-visible');
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => element.classList.remove('is-visible'), 3800);
  }

  async function api(path, options) {
    const config = options || {};
    const method = config.method || 'GET';
    const opts = {
      method,
      credentials: 'same-origin',
      headers: { Accept: 'application/json' }
    };
    if (method !== 'GET') {
      opts.headers['Content-Type'] = 'application/json';
      if (state.csrf) opts.headers['X-CSRF-Token'] = state.csrf;
      opts.body = JSON.stringify(config.body || {});
    }
    const res = await fetch(path, opts);
    let data = {};
    try {
      data = await res.json();
    } catch (err) {
      data = {};
    }
    if (res.status === 401 && path !== '/api/auth/session') {
      window.location.replace('/login');
    }
    if (!res.ok || data.ok === false) {
      const error = new Error(data.message || 'Request failed.');
      error.status = res.status;
      error.code = data.error || 'error';
      throw error;
    }
    return data;
  }

  /* -------------------------------------------------------------- rendering */
  function tickUptime() {
    const uptime = $('ov-uptime');
    if (uptime) {
      if (state.bot.online && state.bot.connected_at) {
        uptime.textContent = formatDuration(nowServer() - state.bot.connected_at);
      } else {
        uptime.textContent = '–';
      }
    }
    const seen = $('ov-seen');
    if (seen) seen.textContent = state.bot.last_seen ? relativeTime(state.bot.last_seen) : '–';
  }

  function tickRelativeTimes() {
    document.querySelectorAll('[data-ts]').forEach((element) => {
      const ts = Number(element.dataset.ts);
      if (ts) element.textContent = relativeTime(ts);
    });
  }

  function updateClock() {
    const clock = $('clock');
    if (!clock) return;
    const now = new Date();
    clock.textContent = `${pad2(now.getHours())}:${pad2(now.getMinutes())}:${pad2(now.getSeconds())}`;
  }

  function setScore(id, text, mode) {
    const element = $(id);
    if (!element) return;
    element.textContent = text;
    element.className = 'score-value' + (mode ? ` ${mode}` : '');
  }

  function updateBadges() {
    const unread = state.alerts.filter((alert) => !alert.read).length;
    [['nav-unread', unread], ['tab-unread', unread]].forEach(([id, count]) => {
      const element = $(id);
      if (!element) return;
      element.textContent = count > 99 ? '99+' : String(count);
      element.hidden = count === 0;
    });
    const overview = $('ov-unread');
    if (overview) {
      overview.textContent = String(unread);
      overview.className = 'score-value ' + (unread > 0 ? 'is-on' : 'is-off');
    }
  }

  function makeLogRow(log) {
    const row = document.createElement('div');
    row.className = 'log-line';
    const ts = document.createElement('span');
    ts.className = 'log-ts';
    ts.textContent = log.ts || '';
    const level = document.createElement('span');
    level.className = 'log-level ' + levelClass(log.level);
    level.textContent = log.level || 'Info';
    const msg = document.createElement('span');
    msg.className = 'log-msg';
    msg.textContent = log.msg || '';
    row.append(ts, level, msg);
    return row;
  }

  function makeSignalRow(alert) {
    const row = document.createElement('div');
    row.className = 'signal-row';
    const tag = document.createElement('span');
    tag.className = 'tag tag--' + tagClass(alert.kind);
    tag.textContent = kindLabel(alert.kind);
    const copy = document.createElement('div');
    copy.className = 'signal-copy';
    const title = document.createElement('p');
    title.className = 'signal-title';
    title.textContent = alert.title || '';
    const body = document.createElement('p');
    body.className = 'signal-body';
    body.textContent = alert.body || '';
    copy.append(title, body);
    const time = document.createElement('time');
    time.className = 'signal-time';
    time.dataset.ts = String(alert.ts || '');
    time.textContent = relativeTime(alert.ts);
    row.append(tag, copy, time);
    return row;
  }

  function renderStatus() {
    const online = !!state.bot.online;
    const word = $('ov-status');
    word.textContent = online ? 'ONLINE' : 'OFFLINE';
    word.className = 'status-word ' + (online ? 'is-on' : 'is-off');
    $('ov-beacon').className = 'beacon ' + (online ? 'is-on' : 'is-off');
    ['side-dot', 'top-dot'].forEach((id) => {
      const dot = $(id);
      if (dot) dot.className = 'status-dot ' + (online ? 'is-on' : 'is-off');
    });
    $('side-status').textContent = online ? 'Online' : 'Offline';
    $('top-status').textContent = online ? 'Online' : 'Offline';
    const phone = $('phone-status');
    if (phone) phone.textContent = online ? 'ONLINE' : 'WAITING';

    const title = $('ov-title');
    title.textContent = '';
    title.append(online ? 'All quiet, ' : 'Standing by, ');
    const em = document.createElement('em');
    em.textContent = online ? 'for now.' : 'waiting.';
    title.append(em);
    $('ov-lede').textContent = online
      ? 'The selfbot is connected. Signals, controls and logs are live.'
      : 'The selfbot is not running. The console stays ready for alerts and settings.';

    $('ov-devices').textContent = String(state.push.devices || 0);
    const seen = $('ov-seen');
    if (seen) seen.textContent = state.bot.last_seen ? relativeTime(state.bot.last_seen) : '–';
    tickUptime();
  }

  function renderOverviewAlerts() {
    const box = $('ov-alerts');
    if (!box) return;
    box.textContent = '';
    if (!state.alerts.length) {
      const empty = document.createElement('p');
      empty.className = 'empty empty--small';
      empty.textContent = 'No signals yet.';
      box.append(empty);
      return;
    }
    state.alerts.slice(0, 4).forEach((alert) => box.append(makeSignalRow(alert)));
  }

  function renderOverviewLog() {
    const box = $('ov-log');
    if (!box) return;
    box.textContent = '';
    const recent = state.logs.slice(-6);
    if (!recent.length) {
      const empty = document.createElement('p');
      empty.className = 'empty empty--small';
      empty.textContent = 'No log entries yet.';
      box.append(empty);
      return;
    }
    recent.forEach((log) => box.append(makeLogRow(log)));
  }

  function renderOverview() {
    const config = state.config;
    const bot = state.bot;
    const afk = bot.afk || {};

    const farmOn = !!config.farm_enabled;
    setScore('ov-farm', farmOn ? 'ON' : 'OFF', farmOn ? 'is-on' : 'is-off');
    $('ov-farm-note').textContent = farmOn && !bot.farm_ready
      ? 'Farm channel missing — set it with .setfarm'
      : (farmOn ? 'Auto work & dailies running' : 'Auto work & dailies');

    const rouletteOn = !!config.auto_roulette_enabled;
    setScore('ov-roulette', rouletteOn ? 'ON' : 'OFF', rouletteOn ? 'is-on' : 'is-off');
    $('ov-roulette-note').textContent = rouletteOn && !bot.casino_ready
      ? 'Casino channel missing — start it once in Discord'
      : (rouletteOn ? 'Auto betting loop running' : 'Auto betting loop');

    setScore('ov-afk', afk.enabled ? 'AFK' : 'ACTIVE', afk.enabled ? 'is-on' : 'is-off');
    $('ov-afk-note').textContent = afk.enabled ? 'Auto-reply is armed' : 'AFK auto-reply is off';

    const quickFarm = $('quick-farm');
    quickFarm.classList.toggle('is-on', farmOn);
    $('quick-farm-label').textContent = `Farm ${farmOn ? 'on' : 'off'}`;
    const quickRoulette = $('quick-roulette');
    quickRoulette.classList.toggle('is-on', rouletteOn);
    $('quick-roulette-label').textContent = `Roulette ${rouletteOn ? 'on' : 'off'}`;
    const quickAfk = $('quick-afk');
    quickAfk.classList.toggle('is-on', !!afk.enabled);
    $('quick-afk-label').textContent = `AFK ${afk.enabled ? 'on' : 'off'}`;

    renderOverviewAlerts();
    renderOverviewLog();
    updateBadges();
    tickUptime();
  }

  function renderAlerts() {
    const box = $('alert-list');
    if (!box) return;
    box.textContent = '';
    if (!state.alerts.length) {
      const empty = document.createElement('p');
      empty.className = 'empty';
      empty.textContent = 'Nothing here yet. New signals will land in this inbox.';
      box.append(empty);
      return;
    }
    state.alerts.forEach((alert) => {
      const row = document.createElement('button');
      row.type = 'button';
      row.className = 'alert-row' + (alert.read ? '' : ' is-unread');
      row.dataset.id = alert.id;
      const tag = document.createElement('span');
      tag.className = 'tag tag--' + tagClass(alert.kind);
      tag.textContent = kindLabel(alert.kind);
      const copy = document.createElement('div');
      copy.className = 'alert-copy';
      const title = document.createElement('p');
      title.className = 'alert-title';
      title.textContent = alert.title || '';
      const body = document.createElement('p');
      body.className = 'alert-body';
      body.textContent = alert.body || '';
      copy.append(title, body);
      const time = document.createElement('time');
      time.className = 'alert-time';
      time.dataset.ts = String(alert.ts || '');
      time.textContent = relativeTime(alert.ts);
      const dot = document.createElement('span');
      dot.className = 'unread-dot';
      dot.setAttribute('aria-hidden', 'true');
      row.append(tag, copy, time, dot);
      if (!alert.read) {
        row.title = 'Mark as read';
        row.addEventListener('click', () => markAlertsRead([alert.id]));
      }
      box.append(row);
    });
    tickRelativeTimes();
  }

  function renderPrefs() {
    if (state.dirty.prefs) return;
    $('pref-dm').checked = !!state.prefs.notify_dm;
    $('pref-mention').checked = !!state.prefs.notify_mention;
    $('pref-keyword').checked = !!state.prefs.notify_keyword;
    $('pref-keywords').value = (state.prefs.keywords || []).join(', ');
  }

  function renderControls() {
    const config = state.config;
    const bot = state.bot;
    const afk = bot.afk || {};

    if (!state.dirty.farm) {
      $('farm-enabled').checked = !!config.farm_enabled;
      $('farm-work').value = config.work_cooldown;
      $('farm-slut-cd').value = config.slut_cooldown;
      $('farm-crime-cd').value = config.crime_cooldown;
      $('farm-slut-on').checked = !!config.slut_enabled;
      $('farm-crime-on').checked = !!config.crime_enabled;
      $('farm-dep').checked = !!config.auto_dep;
    }
    const farmTag = $('farm-tag');
    farmTag.textContent = config.farm_enabled ? 'ON' : 'OFF';
    farmTag.className = 'state-tag' + (config.farm_enabled ? ' is-on' : '');
    $('farm-note').hidden = !!bot.farm_ready;

    if (!state.dirty.casino) {
      $('casino-enabled').checked = !!config.auto_roulette_enabled;
      $('casino-base').value = config.auto_roulette_base_bet;
      $('casino-max').value = config.auto_roulette_max_bet;
    }
    const casinoTag = $('casino-tag');
    casinoTag.textContent = config.auto_roulette_enabled ? 'ON' : 'OFF';
    casinoTag.className = 'state-tag' + (config.auto_roulette_enabled ? ' is-on' : '');
    $('casino-note').hidden = !!bot.casino_ready;

    if (!state.dirty.afk) {
      $('afk-enabled').checked = !!afk.enabled;
      $('afk-message').value = afk.message || '';
      $('afk-dm').checked = !!afk.dm_reply;
      $('afk-ping').checked = !!afk.ping_reply;
    }
    const afkTag = $('afk-tag');
    afkTag.textContent = afk.enabled ? 'AFK ON' : 'ACTIVE';
    afkTag.className = 'state-tag' + (afk.enabled ? ' is-on' : '');
  }

  function renderSecurity() {
    const enabled = !!state.security.totp_enabled;
    const tag = $('totp-tag');
    tag.textContent = enabled ? '2FA ON' : '2FA OFF';
    tag.className = 'state-tag' + (enabled ? ' is-on' : '');
    $('totp-start').hidden = enabled || !!state.totpSetup;
    $('totp-disable-form').hidden = !enabled;
    $('totp-setup').hidden = !state.totpSetup;
    if (state.totpSetup) $('totp-secret').textContent = state.totpSetup.secret;
  }

  function renderAll() {
    renderStatus();
    renderOverview();
    if (state.view === 'alerts') renderAlerts();
    renderPrefs();
    renderControls();
    renderSecurity();
    updatePushUI();
    updateInstallUI();
    tickRelativeTimes();
  }

  function applyLightState(incoming) {
    if (!incoming) return;
    state.bot = incoming.bot || {};
    state.config = incoming.config || {};
    if (incoming.prefs) state.prefs = incoming.prefs;
    if (incoming.push) state.push = incoming.push;
    if (incoming.security) state.security = incoming.security;
    state.serverTime = incoming.server_time || state.serverTime;
    state.stateAt = performance.now();
    renderAll();
  }

  function applyFullState(incoming) {
    if (!incoming) return;
    state.alerts = Array.isArray(incoming.alerts) ? incoming.alerts : [];
    state.logs = Array.isArray(incoming.logs) ? incoming.logs.slice(-500) : [];
    applyLightState(incoming);
    renderAlerts();
    renderActivity(true);
  }

  async function refreshState() {
    try {
      const res = await api('/api/state');
      applyFullState(res.state);
    } catch (err) {
      /* keep the last known state */
    }
  }

  /* ---------------------------------------------------------------- routing */
  function currentRoute() {
    const hash = window.location.hash.replace('#', '');
    return ROUTES.includes(hash) ? hash : 'overview';
  }

  function go(route) {
    const next = ROUTES.includes(route) ? route : 'overview';
    state.view = next;
    document.querySelectorAll('.view').forEach((view) => {
      view.classList.toggle('is-active', view.dataset.view === next);
    });
    document.querySelectorAll('[data-route]').forEach((button) => {
      const active = button.dataset.route === next;
      button.classList.toggle('is-active', active);
      if (active) button.setAttribute('aria-current', 'page');
      else button.removeAttribute('aria-current');
    });
    if (window.location.hash !== `#${next}`) {
      window.history.replaceState(null, '', `#${next}`);
    }
    if (next === 'activity') renderActivity(true);
    if (next === 'alerts') renderAlerts();
    window.scrollTo(0, 0);
  }

  function bindNav() {
    document.querySelectorAll('[data-route]').forEach((button) => {
      button.addEventListener('click', () => go(button.dataset.route));
    });
    document.querySelectorAll('[data-goto]').forEach((button) => {
      button.addEventListener('click', () => go(button.dataset.goto));
    });
    window.addEventListener('hashchange', () => go(currentRoute()));
  }

  /* ---------------------------------------------------------------- activity */
  function matchesFilter(log) {
    if (state.logFilter === 'all') return true;
    const level = String(log.level || '').toLowerCase();
    return level === state.logFilter;
  }

  function renderActivity(scrollToEnd) {
    const box = $('log-stream');
    if (!box) return;
    const filtered = state.logs.filter(matchesFilter);
    box.textContent = '';
    if (!filtered.length) {
      const empty = document.createElement('p');
      empty.className = 'empty';
      empty.textContent = 'No events match this view.';
      box.append(empty);
      return;
    }
    const fragment = document.createDocumentFragment();
    filtered.forEach((log) => fragment.append(makeLogRow(log)));
    box.append(fragment);
    if (scrollToEnd) box.scrollTop = box.scrollHeight;
  }

  function appendActivityLog(log) {
    if (state.view !== 'activity' || state.logPaused || !matchesFilter(log)) return;
    const box = $('log-stream');
    if (!box) return;
    const empty = box.querySelector('.empty');
    if (empty) empty.remove();
    const stick = box.scrollHeight - box.scrollTop - box.clientHeight < 60;
    box.append(makeLogRow(log));
    while (box.children.length > 600) box.firstElementChild.remove();
    if (stick) box.scrollTop = box.scrollHeight;
  }

  function bindActivity() {
    document.querySelectorAll('.filter').forEach((button) => {
      button.addEventListener('click', () => {
        state.logFilter = button.dataset.filter || 'all';
        document.querySelectorAll('.filter').forEach((item) => {
          item.classList.toggle('is-active', item === button);
        });
        renderActivity(true);
      });
    });
    $('log-pause').addEventListener('click', () => {
      state.logPaused = !state.logPaused;
      $('log-pause').textContent = state.logPaused ? 'Resume' : 'Pause';
      if (!state.logPaused) renderActivity(true);
    });
    $('log-clear').addEventListener('click', () => {
      state.logs = [];
      renderActivity(true);
      renderOverviewLog();
      toast('Activity view cleared.');
    });
  }

  /* -------------------------------------------------------------- live feed */
  function onLog(entry) {
    if (!entry || typeof entry !== 'object') return;
    state.logs.push(entry);
    if (state.logs.length > 600) state.logs.splice(0, state.logs.length - 600);
    renderOverviewLog();
    appendActivityLog(entry);
  }

  function onAlert(alert) {
    if (!alert || !alert.id) return;
    if (!state.alerts.some((item) => item.id === alert.id)) state.alerts.unshift(alert);
    if (state.alerts.length > 120) state.alerts.length = 120;
    renderAlerts();
    renderOverview();
    tickRelativeTimes();
    if (!alert.read && document.visibilityState === 'visible') {
      toast(`New signal · ${alert.title || 'Alert'}`);
    }
  }

  function connectStream() {
    if (state.stream) {
      try {
        state.stream.close();
      } catch (err) {
        /* ignore */
      }
    }
    const source = new EventSource('/api/stream');
    state.stream = source;
    source.addEventListener('state', (event) => {
      try {
        applyLightState(JSON.parse(event.data));
      } catch (err) {
        /* ignore malformed frame */
      }
    });
    source.addEventListener('log', (event) => {
      try {
        onLog(JSON.parse(event.data));
      } catch (err) {
        /* ignore */
      }
    });
    source.addEventListener('alert', (event) => {
      try {
        onAlert(JSON.parse(event.data));
      } catch (err) {
        /* ignore */
      }
    });
    source.addEventListener('alerts', (event) => {
      try {
        const list = JSON.parse(event.data);
        state.alerts = Array.isArray(list) ? list : [];
        if (state.view === 'alerts') renderAlerts();
        renderOverview();
        tickRelativeTimes();
      } catch (err) {
        /* ignore */
      }
    });
    source.onopen = () => {
      const wasDown = state.streamFailures > 0;
      state.streamFailures = 0;
      if (wasDown || state.streamOpenedBefore) refreshState();
      state.streamOpenedBefore = true;
    };
    source.onerror = () => {
      state.streamFailures += 1;
      if (state.streamFailures === 3) {
        (async () => {
          try {
            const res = await api('/api/auth/session');
            if (!res.authenticated) window.location.replace('/login');
          } catch (err) {
            /* network problem: EventSource keeps retrying */
          }
        })();
      }
    };
  }

  /* ------------------------------------------------------------------- push */
  function isStandalone() {
    return window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
  }

  function pushSupported() {
    return 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
  }

  function urlBase64ToUint8Array(base64String) {
    const padding = '='.repeat((4 - (base64String.length % 4)) % 4);
    const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
    const raw = window.atob(base64);
    const output = new Uint8Array(raw.length);
    for (let index = 0; index < raw.length; index += 1) {
      output[index] = raw.charCodeAt(index);
    }
    return output;
  }

  function updatePushUI() {
    const dot = $('push-dot');
    if (!dot) return;
    const textEl = $('push-state-text');
    const hint = $('push-hint');
    const enable = $('push-enable');
    const test = $('push-test');

    enable.disabled = false;
    test.disabled = false;
    enable.classList.remove('btn-ghost');
    enable.classList.add('btn-primary');

    let text = '';
    let dotClass = '';
    let hintText = '';
    let label = 'Enable notifications';

    if (!state.pushSupported) {
      text = 'Push is not supported in this browser';
      dotClass = 'is-off';
      label = 'Not available';
      enable.disabled = true;
      test.disabled = true;
      hintText = 'Use Chrome, Edge, Firefox or Safari. On iPhone and iPad you need iOS 16.4 or newer and the Home Screen app.';
    } else if (state.pushSubscribed && Notification.permission === 'granted') {
      text = 'Notifications are active on this device';
      dotClass = 'is-on';
      label = 'Turn off on this device';
      enable.classList.remove('btn-primary');
      enable.classList.add('btn-ghost');
    } else if (Notification.permission === 'denied') {
      text = 'Notifications are blocked for this site';
      dotClass = 'is-off';
      label = 'Blocked';
      enable.disabled = true;
      test.disabled = true;
      hintText = 'Allow notifications for this site in your browser settings, then reload the page.';
    } else {
      text = 'Notifications are not enabled on this device';
      label = 'Enable notifications';
      test.disabled = true;
      if (state.isiOS && !isStandalone()) {
        hintText = 'On iPhone and iPad, push works only after adding the console to your Home Screen.';
      }
    }

    dot.className = 'push-dot ' + dotClass;
    textEl.textContent = text;
    hint.textContent = hintText;
    hint.hidden = !hintText;
    enable.textContent = label;
    if (state.pushBusy) enable.disabled = true;

    const devices = state.push.devices || 0;
    $('push-devices-note').textContent = devices === 0
      ? 'No devices subscribed yet'
      : `${devices} device${devices === 1 ? '' : 's'} subscribed`;
  }

  async function initPush() {
    state.pushSupported = pushSupported();
    if (state.pushSupported) {
      try {
        state.swRegistration = await navigator.serviceWorker.register('/sw.js');
        if (Notification.permission === 'granted') {
          const registration = await navigator.serviceWorker.ready;
          state.swRegistration = registration;
          const subscription = await registration.pushManager.getSubscription();
          state.pushSubscribed = !!subscription;
          if (subscription) {
            await api('/api/push/subscribe', { method: 'POST', body: { subscription: subscription.toJSON() } }).catch(() => {});
          }
        }
      } catch (err) {
        state.pushSubscribed = false;
      }
    }
    updatePushUI();
  }

  async function togglePush() {
    if (state.pushBusy || !state.pushSupported) return;
    state.pushBusy = true;
    updatePushUI();
    try {
      if (state.pushSubscribed) {
        const registration = state.swRegistration || await navigator.serviceWorker.ready;
        const subscription = await registration.pushManager.getSubscription();
        if (subscription) {
          const endpoint = subscription.endpoint;
          await subscription.unsubscribe().catch(() => {});
          await api('/api/push/unsubscribe', { method: 'POST', body: { endpoint } }).catch(() => {});
        }
        state.pushSubscribed = false;
        toast('Notifications turned off on this device.');
        await refreshState();
      } else {
        if (state.isiOS && !isStandalone()) {
          const hint = $('push-hint');
          hint.hidden = false;
          hint.textContent = 'On iPhone and iPad, push works only after adding the console to your Home Screen. Open Device and install the app first.';
          toast('Install the app to your Home Screen first.', true);
          return;
        }
        if (!state.push.public_key) await refreshState();
        if (!state.push.public_key) throw new Error('Push key is not available yet.');
        const permission = await Notification.requestPermission();
        if (permission !== 'granted') {
          updatePushUI();
          toast('Notification permission was not granted.', true);
          return;
        }
        const registration = state.swRegistration || await navigator.serviceWorker.ready;
        state.swRegistration = registration;
        if (!registration.active && !registration.installing && !registration.waiting) {
          await navigator.serviceWorker.ready;
        }
        let subscription = await registration.pushManager.getSubscription();
        if (!subscription) {
          subscription = await registration.pushManager.subscribe({
            userVisibleOnly: true,
            applicationServerKey: urlBase64ToUint8Array(state.push.public_key)
          });
        }
        await api('/api/push/subscribe', { method: 'POST', body: { subscription: subscription.toJSON() } });
        state.pushSubscribed = true;
        toast('Notifications enabled on this device.');
        await refreshState();
      }
    } catch (err) {
      toast('Could not update notifications: ' + (err.message || 'unknown error'), true);
    } finally {
      state.pushBusy = false;
      updatePushUI();
    }
  }

  function bindPush() {
    $('push-enable').addEventListener('click', togglePush);
    $('push-test').addEventListener('click', async () => {
      const button = $('push-test');
      setBusy(button, true);
      try {
        const res = await api('/api/push/test', { method: 'POST', body: {} });
        toast(res.message || 'Test notification sent.');
      } catch (err) {
        toast(err.message || 'Test failed.', true);
      } finally {
        setBusy(button, false);
        updatePushUI();
      }
    });
  }

  /* ----------------------------------------------------------------- install */
  function updateInstallUI() {
    const button = $('install-btn');
    const tag = $('install-tag');
    if (!button || !tag) return;
    const standalone = isStandalone();
    tag.textContent = standalone ? 'INSTALLED' : 'WEB';
    tag.className = 'state-tag' + (standalone ? ' is-on' : '');
    if (standalone) {
      button.textContent = 'App installed';
      button.disabled = true;
    } else {
      button.disabled = false;
      button.textContent = state.installPrompt ? 'Install app' : (state.isiOS ? 'Add to Home Screen' : 'Install app');
    }
  }

  function bindInstall() {
    window.addEventListener('beforeinstallprompt', (event) => {
      event.preventDefault();
      state.installPrompt = event;
      updateInstallUI();
    });
    window.addEventListener('appinstalled', () => {
      state.installPrompt = null;
      setMsg($('install-msg'), 'Installed. Open the console from your home screen.', 'ok');
      updateInstallUI();
      toast('App installed.');
    });
    $('install-btn').addEventListener('click', async () => {
      if (isStandalone()) return;
      setMsg($('install-msg'), '');
      if (state.installPrompt) {
        const promptEvent = state.installPrompt;
        state.installPrompt = null;
        promptEvent.prompt();
        try {
          const choice = await promptEvent.userChoice;
          if (choice && choice.outcome === 'accepted') {
            setMsg($('install-msg'), 'Installing…', 'ok');
          } else {
            setMsg($('install-msg'), 'Installation dismissed. You can try again at any time.');
          }
        } catch (err) {
          /* ignore */
        }
        updateInstallUI();
        return;
      }
      if (state.isiOS) {
        setMsg($('install-msg'), 'Tap the Share button in Safari, then choose “Add to Home Screen”.', 'ok');
      } else {
        setMsg($('install-msg'), 'Open your browser menu and choose “Install app” or “Add to Home screen”.', 'ok');
      }
    });
    updateInstallUI();
  }

  /* ----------------------------------------------------------------- alerts */
  function markAlertsRead(ids) {
    const targetIds = ids || state.alerts.filter((alert) => !alert.read).map((alert) => alert.id);
    if (!targetIds.length) return;
    state.alerts = state.alerts.map((alert) => (
      targetIds.includes(alert.id) ? Object.assign({}, alert, { read: true }) : alert
    ));
    renderAlerts();
    renderOverview();
    (async () => {
      try {
        await api('/api/alerts/read', { method: 'POST', body: ids ? { ids } : {} });
      } catch (err) {
        toast(err.message || 'Could not mark alerts as read.', true);
        refreshState();
      }
    })();
  }

  /* ------------------------------------------------------------------ forms */
  function bindDirty(formId, key) {
    const form = $(formId);
    if (!form) return;
    const mark = () => {
      state.dirty[key] = true;
    };
    form.addEventListener('input', mark);
    form.addEventListener('change', mark);
  }

  function bindForms() {
    bindDirty('prefs-form', 'prefs');
    bindDirty('farm-form', 'farm');
    bindDirty('casino-form', 'casino');
    bindDirty('afk-form', 'afk');

    $('prefs-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const button = event.target.querySelector('button[type="submit"]');
      setBusy(button, true);
      setMsg($('prefs-msg'), '');
      try {
        const keywords = $('pref-keywords').value
          .split(',')
          .map((word) => word.trim())
          .filter(Boolean);
        const res = await api('/api/prefs', {
          method: 'POST',
          body: {
            notify_dm: $('pref-dm').checked,
            notify_mention: $('pref-mention').checked,
            notify_keyword: $('pref-keyword').checked,
            keywords
          }
        });
        state.dirty.prefs = false;
        if (res.prefs) state.prefs = res.prefs;
        setMsg($('prefs-msg'), 'Saved.', 'ok');
        toast(res.message || 'Filters saved.');
        await refreshState();
      } catch (err) {
        setMsg($('prefs-msg'), err.message, 'error');
      } finally {
        setBusy(button, false);
      }
    });

    $('farm-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const work = Number($('farm-work').value);
      const slut = Number($('farm-slut-cd').value);
      const crime = Number($('farm-crime-cd').value);
      const checks = [[work, 'Work cooldown'], [slut, 'Slut cooldown'], [crime, 'Crime cooldown']];
      for (const [value, label] of checks) {
        if (!Number.isInteger(value) || value < 1 || value > 1440) {
          setMsg($('farm-msg'), `${label} must be a whole number between 1 and 1440.`, 'error');
          return;
        }
      }
      const button = event.target.querySelector('button[type="submit"]');
      setBusy(button, true);
      setMsg($('farm-msg'), '');
      try {
        const res = await api('/api/actions', {
          method: 'POST',
          body: {
            action: 'farm.save',
            enabled: $('farm-enabled').checked,
            work_cooldown: work,
            slut_cooldown: slut,
            crime_cooldown: crime,
            slut_enabled: $('farm-slut-on').checked,
            crime_enabled: $('farm-crime-on').checked,
            auto_dep: $('farm-dep').checked
          }
        });
        state.dirty.farm = false;
        setMsg($('farm-msg'), res.message || 'Saved.', 'ok');
        toast(res.message || 'Farm settings saved.');
        await refreshState();
      } catch (err) {
        setMsg($('farm-msg'), err.message, 'error');
      } finally {
        setBusy(button, false);
      }
    });

    $('casino-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const base = $('casino-base').value.trim();
      const max = $('casino-max').value.trim();
      const pattern = /^[1-9]\d{0,8}$/;
      if (!pattern.test(base) || !pattern.test(max)) {
        setMsg($('casino-msg'), 'Bets must be whole numbers between 1 and 999,999,999.', 'error');
        return;
      }
      const button = event.target.querySelector('button[type="submit"]');
      setBusy(button, true);
      setMsg($('casino-msg'), '');
      try {
        const res = await api('/api/actions', {
          method: 'POST',
          body: {
            action: 'casino.save',
            enabled: $('casino-enabled').checked,
            auto_roulette_base_bet: base,
            auto_roulette_max_bet: max
          }
        });
        state.dirty.casino = false;
        setMsg($('casino-msg'), res.message || 'Saved.', 'ok');
        toast(res.message || 'Casino settings saved.');
        await refreshState();
      } catch (err) {
        setMsg($('casino-msg'), err.message, 'error');
      } finally {
        setBusy(button, false);
      }
    });

    $('afk-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const button = event.target.querySelector('button[type="submit"]');
      setBusy(button, true);
      setMsg($('afk-msg'), '');
      try {
        const res = await api('/api/actions', {
          method: 'POST',
          body: {
            action: 'afk.save',
            enabled: $('afk-enabled').checked,
            message: $('afk-message').value,
            dm_reply: $('afk-dm').checked,
            ping_reply: $('afk-ping').checked
          }
        });
        state.dirty.afk = false;
        setMsg($('afk-msg'), res.message || 'Saved.', 'ok');
        toast(res.message || 'Presence settings saved.');
        await refreshState();
      } catch (err) {
        setMsg($('afk-msg'), err.message, 'error');
      } finally {
        setBusy(button, false);
      }
    });

    const quickToggle = async (button, action, currentValue) => {
      button.disabled = true;
      try {
        const res = await api('/api/actions', {
          method: 'POST',
          body: { action, enabled: !currentValue }
        });
        toast(res.message || 'Updated.');
        await refreshState();
      } catch (err) {
        toast(err.message || 'Action failed.', true);
      } finally {
        button.disabled = false;
      }
    };
    $('quick-farm').addEventListener('click', () => quickToggle($('quick-farm'), 'farm.toggle', !!state.config.farm_enabled));
    $('quick-roulette').addEventListener('click', () => quickToggle($('quick-roulette'), 'roulette.toggle', !!state.config.auto_roulette_enabled));
    $('quick-afk').addEventListener('click', () => quickToggle($('quick-afk'), 'afk.toggle', !!(state.bot.afk && state.bot.afk.enabled)));
  }

  /* ---------------------------------------------------------------- security */
  function bindSecurity() {
    $('totp-start').addEventListener('click', async () => {
      const button = $('totp-start');
      setBusy(button, true);
      setMsg($('totp-msg'), '');
      try {
        const res = await api('/api/security/totp/start', { method: 'POST', body: {} });
        state.totpSetup = { secret: res.secret };
        renderSecurity();
        $('totp-enable-code').focus();
      } catch (err) {
        toast(err.message || 'Could not start 2FA setup.', true);
      } finally {
        setBusy(button, false);
      }
    });

    $('totp-copy').addEventListener('click', async () => {
      if (!state.totpSetup) return;
      try {
        await navigator.clipboard.writeText(state.totpSetup.secret);
        toast('Setup key copied.');
      } catch (err) {
        toast('Copy failed. Select the key manually.', true);
      }
    });

    $('totp-enable-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const code = $('totp-enable-code').value.trim();
      if (!/^\d{6}$/.test(code)) {
        setMsg($('totp-msg'), 'Enter the 6-digit code from your app.', 'error');
        return;
      }
      const button = event.target.querySelector('button[type="submit"]');
      setBusy(button, true);
      setMsg($('totp-msg'), '');
      try {
        const res = await api('/api/security/totp/enable', { method: 'POST', body: { code } });
        state.totpSetup = null;
        $('totp-enable-code').value = '';
        toast(res.message || 'Two-factor authentication is on.');
        await refreshState();
      } catch (err) {
        setMsg($('totp-msg'), err.message, 'error');
      } finally {
        setBusy(button, false);
      }
    });

    $('totp-disable-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const password = $('totp-disable-password').value;
      if (!password) {
        setMsg($('totp-disable-msg'), 'Enter your password.', 'error');
        return;
      }
      const button = event.target.querySelector('button[type="submit"]');
      setBusy(button, true);
      setMsg($('totp-disable-msg'), '');
      try {
        const res = await api('/api/security/totp/disable', { method: 'POST', body: { password } });
        $('totp-disable-password').value = '';
        toast(res.message || 'Two-factor authentication is off.');
        await refreshState();
      } catch (err) {
        setMsg($('totp-disable-msg'), err.message, 'error');
      } finally {
        setBusy(button, false);
      }
    });

    $('password-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const current = $('pw-current').value;
      const next = $('pw-new').value;
      const confirm = $('pw-confirm').value;
      if (!current) {
        setMsg($('pw-msg'), 'Enter your current password.', 'error');
        return;
      }
      if (next.length < 10) {
        setMsg($('pw-msg'), 'The new password needs at least 10 characters.', 'error');
        return;
      }
      if (next !== confirm) {
        setMsg($('pw-msg'), 'The new passwords do not match.', 'error');
        return;
      }
      const button = event.target.querySelector('button[type="submit"]');
      setBusy(button, true);
      setMsg($('pw-msg'), '');
      try {
        const res = await api('/api/auth/change-password', {
          method: 'POST',
          body: { current_password: current, new_password: next }
        });
        $('pw-current').value = '';
        $('pw-new').value = '';
        $('pw-confirm').value = '';
        setMsg($('pw-msg'), res.message || 'Password updated.', 'ok');
        toast('Password updated.');
      } catch (err) {
        setMsg($('pw-msg'), err.message, 'error');
      } finally {
        setBusy(button, false);
      }
    });
  }

  async function logout() {
    try {
      await api('/api/auth/logout', { method: 'POST', body: {} });
    } catch (err) {
      /* redirect anyway */
    }
    window.location.replace('/login');
  }

  /* -------------------------------------------------------------------- boot */
  async function boot() {
    if (state.booted) return;
    state.booted = true;
    state.isiOS = /iphone|ipad|ipod/i.test(navigator.userAgent)
      || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);

    bindNav();
    bindForms();
    bindPush();
    bindInstall();
    bindSecurity();
    bindActivity();
    $('logout-btn').addEventListener('click', logout);
    $('logout-btn-mobile').addEventListener('click', logout);
    $('mark-all-read').addEventListener('click', () => markAlertsRead(null));

    updateClock();
    window.setInterval(() => {
      updateClock();
      tickUptime();
    }, 1000);
    window.setInterval(tickRelativeTimes, 20000);

    try {
      const session = await api('/api/auth/session');
      if (!session.authenticated) {
        window.location.replace('/login');
        return;
      }
      state.csrf = session.csrf;
    } catch (err) {
      window.location.replace('/login');
      return;
    }

    await refreshState();
    go(currentRoute());
    connectStream();
    await initPush();
    renderAll();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
