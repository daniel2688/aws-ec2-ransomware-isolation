(() => {
  'use strict';
  const cfg = window.APP_CONFIG;
  const $ = (id) => document.getElementById(id);
  const store = window.sessionStorage;
  const RE_INSTANCE = /^i-[0-9a-f]{8,17}$/;

  /* ---------- utilidades ---------- */
  const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const randomString = (n = 64) => b64url(crypto.getRandomValues(new Uint8Array(n)));
  const sha256 = (s) => crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  const parseJwt = (t) => {
    const p = t.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(decodeURIComponent(atob(p).split('')
      .map((c) => '%' + c.charCodeAt(0).toString(16).padStart(2, '0')).join('')));
  };
  const show = (el, on) => { el.hidden = !on; };
  const setText = (el, t) => { el.textContent = t; };

  /* ---------- errores de negocio devueltos por la API ---------- */
  const ERROR_MAP = {
    INSTANCE_NOT_FOUND: { cls: 'err', label: 'NO ENCONTRADA', title: 'La instancia no existe en la región seleccionada',
      text: 'No se encontró esa instancia EC2 en la región y cuenta indicadas. No se realizó ningún cambio. ' +
            'Verifica que la región sea la correcta (la instancia puede estar en otra región) y que el ID esté bien escrito.' },
    INSTANCE_TERMINATED: { cls: 'warn', label: 'TERMINADA', title: 'La instancia está terminada',
      text: 'No se puede aislar una instancia terminada o en proceso de terminación.' },
    REGION_NOT_ALLOWED: { cls: 'err', label: 'REGIÓN NO PERMITIDA', title: 'Región no permitida',
      text: 'La región seleccionada no está habilitada para el aislamiento.' },
    LAMBDA_NOT_DEPLOYED: { cls: 'err', label: 'SERVICIO NO DISPONIBLE', title: 'Servicio no disponible en esta región',
      text: 'El servicio de aislamiento no está desplegado en esta región. Contacta a Cloud Operations.' },
    CONFIG_ERROR: { cls: 'err', label: 'ERROR DE CONFIGURACIÓN', title: 'Error de configuración del servicio',
      text: 'Hay un problema de configuración en el servicio de aislamiento. Contacta a Cloud Operations.' }
  };

  /* ---------- sesión ---------- */
  const getSession = () => {
    const token = store.getItem('id_token');
    if (!token) return null;
    try {
      const c = parseJwt(token);
      if (c.exp * 1000 < Date.now() + 15000) { store.removeItem('id_token'); return null; }
      return { token, email: c.email || c['cognito:username'] || 'usuario' };
    } catch (e) { store.removeItem('id_token'); return null; }
  };

  async function startLogin() {
    const verifier = randomString(64);
    const state = randomString(16);
    store.setItem('pkce_verifier', verifier);
    store.setItem('oauth_state', state);
    const params = new URLSearchParams({
      response_type: 'code', client_id: cfg.clientId, redirect_uri: cfg.redirectUri,
      scope: 'openid email profile', state,
      code_challenge_method: 'S256', code_challenge: b64url(await sha256(verifier))
    });
    if (cfg.identityProvider) params.set('identity_provider', cfg.identityProvider);
    window.location.assign(cfg.cognitoDomain + '/oauth2/authorize?' + params.toString());
  }

  async function handleCallback(params) {
    const err = params.get('error');
    if (err) throw new Error(params.get('error_description') || err);
    if (params.get('state') !== store.getItem('oauth_state')) throw new Error('Estado de login inválido. Intenta de nuevo.');
    const res = await fetch(cfg.cognitoDomain + '/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code', client_id: cfg.clientId, code: params.get('code'),
        redirect_uri: cfg.redirectUri, code_verifier: store.getItem('pkce_verifier') || ''
      })
    });
    if (!res.ok) throw new Error('No se pudo completar el inicio de sesión (' + res.status + ').');
    const data = await res.json();
    store.setItem('id_token', data.id_token);
    store.removeItem('pkce_verifier'); store.removeItem('oauth_state');
  }

  function logout() {
    store.clear();
    const p = new URLSearchParams({ client_id: cfg.clientId, logout_uri: cfg.redirectUri });
    window.location.assign(cfg.cognitoDomain + '/logout?' + p.toString());
  }

  /* ---------- aviso a otras partes de la UI (p. ej. botón "Ver en el historial") ---------- */
  const emit = (name, detail) => document.dispatchEvent(new CustomEvent(name, { detail }));

  /* ---------- UI ---------- */
  function fillSelects() {
    const acc = $('account'); acc.replaceChildren();
    cfg.accounts.forEach((a) => { const o = document.createElement('option'); o.value = a.id; o.textContent = `${a.name} (${a.id})`; acc.append(o); });
    const reg = $('region'); reg.replaceChildren();
    cfg.regions.forEach((r) => { const o = document.createElement('option'); o.value = r; o.textContent = r; reg.append(o); });
  }
  function dl(target, pairs) {
    target.replaceChildren();
    pairs.forEach(([k, v]) => {
      const dt = document.createElement('dt'); dt.textContent = k;
      const dd = document.createElement('dd'); dd.textContent = v;
      target.append(dt, dd);
    });
  }
  function showResult(cls, title, text, details) {
    const card = $('resultCard'); card.className = 'card ' + cls; show(card, true);
    setText($('resultTitle'), title); setText($('resultText'), text); dl($('resultDetails'), details || []);
    card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  function readForm() {
    return { accountId: $('account').value, region: $('region').value,
             instanceId: $('instanceId').value.trim().toLowerCase(), reason: $('reason').value.trim() };
  }
  function validate(d) {
    const okId = RE_INSTANCE.test(d.instanceId), okReason = d.reason.length >= 5;
    show($('instanceHelp'), !okId); show($('reasonHelp'), !okReason);
    return okId && okReason;
  }

  async function callApi(session, data) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), cfg.requestTimeoutMs);
    try {
      // Cognito authorizer (REST API): se envía el ID token tal cual en Authorization
      const res = await fetch(cfg.apiUrl, {
        method: 'POST', signal: ctrl.signal,
        headers: { 'Content-Type': 'application/json', 'Authorization': session.token },
        body: JSON.stringify(data)
      });
      let body = null; try { body = await res.json(); } catch (e) { /* sin cuerpo JSON */ }
      return { status: res.status, body };
    } finally { clearTimeout(timer); }
  }

  async function execute(session, data) {
    const btn = $('submitBtn'); emit('isolation:start'); btn.disabled = true; btn.classList.add('loading'); btn.textContent = 'Aislando…';
    showResult('warn', 'Procesando…', 'Esperando la respuesta del servicio. No cierres ni repitas la solicitud.', []);
    const base = { time: Date.now(), instanceId: data.instanceId, accountId: data.accountId, region: data.region };
    try {
      const { status, body } = await callApi(session, data);
      const r = body && body.result ? body.result : {};
      if (status === 200 && body && body.status === 'ISOLATED') {
        const already = r.status === 'already-isolated';
        showResult(already ? 'warn' : 'ok', already ? 'La instancia ya estaba aislada' : 'EC2 aislada correctamente',
          already ? 'No se hicieron cambios nuevos.' : 'La instancia quedó sin red ni permisos AWS. Seguridad Cloud recibirá el aviso por correo.',
          [['Instancia', r.instanceId || data.instanceId], ['SG de aislamiento', r.isolationSg || '-'],
           ['Snapshots', (r.snapshots || []).join(', ') || '-']]);
        emit('isolation:result', { ...base, label: already ? 'YA AISLADA' : 'AISLADA' });
      } else if (status === 401 || status === 403) {
        showResult('err', 'No autorizado', 'Tu sesión no es válida o tu usuario no tiene permiso para ejecutar esta acción.', []);
        emit('isolation:result', { ...base, label: 'NO AUTORIZADO' });
        if (status === 401) { store.removeItem('id_token'); }
      } else {
        // El backend devuelve { status:'ERROR', code, message } con códigos de negocio (ver ERROR_MAP)
        const code = body && (body.code || r.code);
        const known = ERROR_MAP[code];
        const apiMsg = body && (body.message || r.error);
        const details = [['Instancia', data.instanceId], ['Cuenta', data.accountId], ['Región consultada', data.region]];
        const hint = body && body.suggestedRegion;   // región donde sí existe la instancia (si el backend la encontró)
        if (hint) details.push(['La instancia sí existe en', hint]);
        if (known) {
          showResult(known.cls, known.title, apiMsg || known.text, details);
          emit('isolation:result', { ...base, label: known.label });
        } else {
          showResult('err', 'No se pudo aislar la instancia (' + status + ')', apiMsg || 'Error inesperado', []);
          emit('isolation:result', { ...base, label: 'FALLO' });
        }
      }
    } catch (e) {
      const timeout = e.name === 'AbortError';
      showResult('warn', timeout ? 'Sin respuesta a tiempo' : 'Error de red',
        timeout ? 'El aislamiento puede seguir en curso. Revisa el correo de Seguridad Cloud o la consola antes de reintentar.'
                : 'No se pudo contactar al servicio. Verifica tu conexión y reintenta.', []);
      emit('isolation:result', { ...base, label: timeout ? 'SIN RESPUESTA' : 'ERROR DE RED' });
    } finally { btn.disabled = false; btn.classList.remove('loading'); btn.textContent = 'Aislar EC2…'; }
  }

  function openConfirm(session, data) {
    const acc = cfg.accounts.find((a) => a.id === data.accountId);
    dl($('confirmSummary'), [['Instancia', data.instanceId], ['Cuenta', `${acc ? acc.name : ''} (${data.accountId})`],
      ['Región', data.region], ['Motivo', data.reason], ['Solicita', session.email]]);
    const input = $('confirmInput'), ok = $('confirmOk'), dlg = $('confirmDialog');
    input.value = ''; ok.disabled = true;
    input.oninput = () => { ok.disabled = input.value.trim().toLowerCase() !== data.instanceId; };
    $('confirmCancel').onclick = () => dlg.close();
    ok.onclick = () => { dlg.close(); execute(session, data); };
    dlg.showModal(); input.focus();
  }

  /* ---------- arranque ---------- */
  async function init() {
    $('loginBtn').addEventListener('click', startLogin);
    $('logoutBtn').addEventListener('click', logout);
    const params = new URLSearchParams(window.location.search);
    if (params.has('code') || params.has('error')) {
      try { await handleCallback(params); }
      catch (e) { show($('loginView'), true); setText($('loginError'), e.message); show($('loginError'), true);
        history.replaceState({}, '', cfg.redirectUri); return; }
      history.replaceState({}, '', cfg.redirectUri);
    }
    const session = getSession();
    if (!session) { show($('loginView'), true); return; }
    setText($('userEmail'), session.email); setText($('userAvatar'), (session.email[0] || '?').toUpperCase()); show($('userbox'), true); show($('appView'), true);
    fillSelects();
    $('isoForm').addEventListener('submit', (ev) => {
      ev.preventDefault();
      const s = getSession(); if (!s) { window.location.reload(); return; }
      const data = readForm(); if (validate(data)) openConfirm(s, data);
    });
  }
  init();
})();
