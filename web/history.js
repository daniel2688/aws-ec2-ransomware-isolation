/* Pestaña "Historial": consulta GET /history (DynamoDB), filtro por ID de EC2, filtro de estado,
   detalle ANTES/DESPUÉS (SGs e instance profile) y exportación CSV.
   Usa el mismo ID token que app.js. No modifica la lógica de aislamiento. */
(() => {
  'use strict';
  const cfg = window.APP_CONFIG || {};
  const $ = (id) => document.getElementById(id);
  const store = window.sessionStorage;

  // URL del historial: config.historyUrl si existe; si no, se deriva de apiUrl (…/isolate -> …/history)
  const HIST_URL = cfg.historyUrl || String(cfg.apiUrl || '').replace(/\/isolate\/?$/, '/history');
  const TIMEOUT_MS = 20000;

  const STATUS = {
    ISOLATED:         { label: 'AISLADA',       cls: 'ok'   },
    ALREADY_ISOLATED: { label: 'YA AISLADA',    cls: 'warn' },
    FAILED:           { label: 'FALLO',         cls: 'err'  },
    DENIED:           { label: 'NO AUTORIZADO', cls: 'err'  },
    REJECTED:         { label: 'RECHAZADA',     cls: 'warn' }
  };
  const GROUPS = {            // filtro de estado (en el navegador)
    ok:   ['ISOLATED', 'ALREADY_ISOLATED'],
    fail: ['FAILED', 'DENIED', 'REJECTED']
  };

  let rows = [];
  const selected = new Set();  // registros marcados para el CSV (clave: instance_id|timestamp)
  const keyOf = (r) => r.instance_id + '|' + r.timestamp;
  let canDelete = false;       // el backend indica si este usuario es admin (ADMIN_USERS)
  let loadedOnce = false;
  let seq = 0;                 // descarta respuestas antiguas si el usuario busca de nuevo

  const show = (el, on) => { el.hidden = !on; };

  /* ---------- pestañas ---------- */
  function selectTab(name) {
    const hist = name === 'history';
    $('tabIsolate').classList.toggle('is-active', !hist);
    $('tabHistory').classList.toggle('is-active', hist);
    $('tabIsolate').setAttribute('aria-selected', String(!hist));
    $('tabHistory').setAttribute('aria-selected', String(hist));
    show($('paneIsolate'), !hist);
    show($('paneHistory'), hist);
    if (hist && !loadedOnce) load();
  }

  /* ---------- utilidades ---------- */
  function fmt(item) {
    // timestamp_lima: 2026-12-01T14:26:44-05:00  ->  01/12/2026  14:26:44
    const m = String(item.timestamp_lima || '').match(/^(\d{4})-(\d{2})-(\d{2})T(\d{2}:\d{2}:\d{2})/);
    return m ? { date: `${m[3]}/${m[2]}/${m[1]}`, time: m[4] } : { date: '-', time: '' };
  }
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }
  const hasSnapshot = (s) => s && typeof s === 'object' && Object.keys(s).length > 0;
  const sgText = (list) => (Array.isArray(list) ? list : [])
    .map((g) => (g.name ? `${g.id} (${g.name})` : g.id)).join(', ');
  function visibleRows() {
    const f = $('histStatus').value;
    return f === 'all' ? rows : rows.filter((r) => GROUPS[f].includes(r.status));
  }

  /* ---------- detalle ANTES / DESPUÉS ---------- */
  function panel(kind, title, snap) {
    const box = el('div', 'ba-panel ' + kind);
    box.append(el('h4', 'ba-title', title));
    const dl = el('dl', 'ba-list');
    const row = (k, v) => {
      dl.append(el('dt', '', k));
      const dd = el('dd');
      if (Array.isArray(v)) {
        if (!v.length) dd.textContent = '—';
        v.forEach((g) => {
          const chip = el('span', 'chip');
          chip.append(el('span', 'mono', g.id));
          if (g.name) chip.append(el('span', 'chip-name', g.name));
          dd.append(chip);
        });
      } else {
        dd.textContent = v;
        if (typeof v === 'string' && v !== '—') dd.className = 'mono';
      }
      dl.append(dd);
    };
    row('Security Groups', snap.securityGroups || []);
    row('Instance profile (rol)', snap.instanceProfile || 'Ninguno');
    row('Protección contra terminación', snap.terminationProtection ? 'Activada' : 'Desactivada');
    row('Auto Scaling Group', snap.autoScalingGroup || '—');
    box.append(dl);
    return box;
  }
  function detailContent(r) {
    const wrap = el('div', 'detail');
    if (hasSnapshot(r.before) || hasSnapshot(r.after)) {
      const cols = el('div', 'ba-grid');
      cols.append(panel('before', 'Antes del aislamiento', r.before || {}));
      cols.append(el('div', 'ba-arrow', '→'));
      cols.append(panel('after', 'Después del aislamiento', r.after || {}));
      wrap.append(cols);
    } else {
      const note = r.status === 'ISOLATED'
        ? 'Este registro es anterior a la captura del antes y después, por eso no hay datos de SGs ni de rol.'
        : (r.status === 'ALREADY_ISOLATED'
          ? 'La instancia ya estaba aislada: no se modificó. Revisa el registro de aislamiento original en esta misma instancia.'
          : 'No se modificó la instancia en esta solicitud.');
      wrap.append(el('p', 'hint', note));
    }
    const meta = [];
    if (r.snapshots && r.snapshots.length) meta.push(['Snapshots (evidencia)', r.snapshots.join(', ')]);
    // El SG de aislamiento ya figura en el panel "Después"; solo se repite si ese panel no lo incluye (registros antiguos)
    const afterSgs = (r.after && Array.isArray(r.after.securityGroups)) ? r.after.securityGroups : [];
    if (r.isolation_sg && !afterSgs.some((g) => g.id === r.isolation_sg)) meta.push(['SG de aislamiento', r.isolation_sg]);
    if (r.error) meta.push(['Error', r.error]);
    if (r.request_id) meta.push(['ID de ejecución', r.request_id]);
    if (meta.length) {
      const dl = el('dl', 'meta-list');
      meta.forEach(([k, v]) => { dl.append(el('dt', '', k)); dl.append(el('dd', 'mono' + (k === 'Error' ? ' is-error' : ''), v)); });
      wrap.append(dl);
    }
    return wrap;
  }

  /* ---------- eliminar los registros marcados (solo administradores) ---------- */
  let deleting = false;
  function askDelete() {
    const n = selectedVisible().length;
    if (!n || deleting) return;
    $('histDelQ').textContent = n === 1
      ? '¿Eliminar el registro marcado? Esta acción no se puede deshacer.'
      : `¿Eliminar los ${n} registros marcados? Esta acción no se puede deshacer.`;
    show($('histDelConfirm'), true); $('histDelNo').focus();
  }
  async function deleteOne(token, r) {
    const url = HIST_URL + '?instanceId=' + encodeURIComponent(r.instance_id) + '&timestamp=' + encodeURIComponent(r.timestamp);
    const res = await fetch(url, { method: 'DELETE', headers: { 'Authorization': token } });
    let body = null; try { body = await res.json(); } catch (e) { /* sin JSON */ }
    if (res.status === 401) return { unauthorized: true };
    if (res.ok || res.status === 404) return { ok: true };          // 404 = ya no existía
    return { ok: false, error: (body && body.error) || `error ${res.status}` };
  }
  async function deleteSelected() {
    if (deleting) return;
    const token = store.getItem('id_token');
    if (!token) { window.location.reload(); return; }
    const targets = selectedVisible();
    if (!targets.length) return;
    deleting = true; setError('');
    const yes = $('histDelYes'), no = $('histDelNo');
    yes.disabled = no.disabled = true; updateSelectionUI();

    const done = new Set(), failed = [];
    let finished = 0, expired = false;
    const queue = targets.slice();
    const worker = async () => {                                     // 3 borrados en paralelo como máximo
      while (queue.length && !expired) {
        const r = queue.shift();
        try {
          const out = await deleteOne(token, r);
          if (out.unauthorized) { expired = true; break; }
          if (out.ok) done.add(keyOf(r)); else failed.push(out.error);
        } catch (e) { failed.push('sin conexión'); }
        finished++; yes.textContent = `Eliminando ${finished}/${targets.length}…`;
      }
    };
    await Promise.all([worker(), worker(), worker()]);

    if (expired) { store.removeItem('id_token'); window.location.reload(); return; }
    rows = rows.filter((x) => !done.has(keyOf(x)));
    done.forEach((k) => selected.delete(k));
    deleting = false;
    yes.disabled = no.disabled = false; yes.textContent = 'Sí, eliminar';
    show($('histDelConfirm'), false);
    if (failed.length) {
      setError(`No se pudieron eliminar ${failed.length} de ${targets.length} registros (${[...new Set(failed)].join('; ')}).`);
    }
    render();
  }

  /* ---------- selección para exportar ---------- */
  function toggle(r, on) { on ? selected.add(keyOf(r)) : selected.delete(keyOf(r)); updateSelectionUI(); }
  function selectedVisible() { return visibleRows().filter((r) => selected.has(keyOf(r))); }
  function updateSelectionUI() {
    const vis = visibleRows(), n = selectedVisible().length;
    const all = $('histSelAll');
    all.checked = vis.length > 0 && n === vis.length;
    all.indeterminate = n > 0 && n < vis.length;
    $('histCsv').textContent = n > 0 ? `Exportar CSV (${n})` : 'Exportar CSV';
    $('histCsv').title = n > 0 ? 'Exporta solo los registros marcados' : 'Exporta todos los registros visibles';
    $('histSelClear').hidden = n === 0;
    // Tacho de eliminar: solo administradores; se activa cuando hay registros marcados
    const del = $('histDelete');
    del.hidden = !canDelete;
    del.disabled = n === 0 || deleting;
    $('histDelLabel').textContent = n > 0 ? `Eliminar (${n})` : 'Eliminar';
    del.title = n > 0 ? 'Eliminar los registros marcados' : 'Marca registros con el check para poder eliminarlos';
    if (!deleting) show($('histDelConfirm'), false);                // si cambia la selección, se cancela la confirmación
  }

  /* ---------- render ---------- */
  function render() {
    const list = visibleRows();
    const body = $('histBody'); body.replaceChildren();
    show($('histTable'), list.length > 0);
    show($('histEmpty'), loadedOnce && list.length === 0 && $('histError').hidden);
    $('histCsv').disabled = list.length === 0;

    list.forEach((r, i) => {
      const tr = document.createElement('tr');
      tr.className = 'data-row';
      const d = fmt(r);

      const tdSel = el('td', 'sel-cell'); tdSel.dataset.label = 'Seleccionar';
      const cb = document.createElement('input');
      cb.type = 'checkbox'; cb.className = 'row-check'; cb.checked = selected.has(keyOf(r));
      cb.setAttribute('aria-label', 'Seleccionar registro de ' + r.instance_id + ' del ' + fmt(r).date + ' ' + fmt(r).time);
      cb.addEventListener('change', () => { cb[cb.checked ? 'setAttribute' : 'removeAttribute']('checked', ''); toggle(r, cb.checked); });
      tdSel.append(cb);
      const st = STATUS[r.status] || { label: r.status || '-', cls: 'warn' };

      const tdDate = el('td', 'nowrap'); tdDate.dataset.label = 'Fecha y hora (Lima)';
      tdDate.append(el('span', 'cell-main', d.date), el('span', 'cell-sub mono', d.time));

      const tdInst = el('td', 'nowrap'); tdInst.dataset.label = 'Instancia';
      tdInst.append(el('span', 'cell-main mono', r.instance_id));

      const tdAcc = el('td', 'nowrap'); tdAcc.dataset.label = 'Cuenta / región';
      tdAcc.append(el('span', 'cell-main mono', r.account_id), el('span', 'cell-sub', r.region));

      const tdSt = el('td', 'nowrap'); tdSt.dataset.label = 'Estado';
      tdSt.append(el('span', 'tag ' + st.cls, st.label));

      const tdBy = el('td'); tdBy.dataset.label = 'Solicitado por';
      tdBy.append(el('span', 'cell-main', r.requested_by || '-'));

      const tdWhy = el('td'); tdWhy.dataset.label = 'Motivo / detalle';
      tdWhy.append(el('span', 'cell-main', r.reason || '-'));
      // En la fila solo el motivo escrito por el usuario; el error (y el antes/después) van en el detalle desplegable
      const btn = el('button', 'link-btn', 'Ver detalle');
      btn.type = 'button'; btn.setAttribute('aria-expanded', 'false'); btn.setAttribute('aria-controls', 'detail-' + i);
      const actions = el('div', 'row-actions');
      actions.append(btn);
      tdWhy.append(actions);

      tr.append(tdSel, tdDate, tdInst, tdAcc, tdSt, tdBy, tdWhy);

      const dr = document.createElement('tr');
      dr.className = 'detail-row'; dr.id = 'detail-' + i; dr.hidden = true;
      const dtd = el('td'); dtd.colSpan = 7; dtd.append(detailContent(r)); dr.append(dtd);

      btn.addEventListener('click', () => {
        const open = dr.hidden;
        dr.hidden = !open; tr.classList.toggle('is-open', open);
        btn.setAttribute('aria-expanded', String(open));
        btn.textContent = open ? 'Ocultar detalle' : 'Ver detalle';
      });
      body.append(tr, dr);
    });

    updateSelectionUI();
    const total = rows.length;
    $('histMeta').textContent = !loadedOnce ? '' :
      (list.length === total ? `${total} registro${total === 1 ? '' : 's'}` : `${list.length} de ${total} registros`) +
      ' · más recientes primero';
  }

  function setError(msg) {
    $('histError').textContent = msg || '';
    show($('histError'), !!msg);
  }
  function setLoading(on) {
    show($('histLoading'), on);
    $('histSearch').disabled = on; $('histRefresh').disabled = on;
    if (on) { show($('histTable'), false); show($('histEmpty'), false); $('histCsv').disabled = true; }
  }

  /* ---------- carga ---------- */
  async function load() {
    const token = store.getItem('id_token');
    if (!token) { window.location.reload(); return; }
    const term = $('histQuery').value.trim().toLowerCase();
    if (term && !/^[i0-9a-f-]{1,19}$/.test(term)) { setError('Usa el ID de la instancia (o una parte). Solo letras a–f, números y guion.'); return; }
    if (term && term.length < 4) { setError('Escribe al menos 4 caracteres del ID.'); return; }

    const mine = ++seq;
    setError(''); setLoading(true);
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
    try {
      const url = HIST_URL + (term ? '?instanceId=' + encodeURIComponent(term) : '');
      const res = await fetch(url, { method: 'GET', signal: ctrl.signal, headers: { 'Authorization': token } });
      let body = null; try { body = await res.json(); } catch (e) { /* sin JSON */ }
      if (mine !== seq) return;
      if (res.status === 401) { store.removeItem('id_token'); setError('Tu sesión expiró. Vuelve a iniciar sesión.'); setTimeout(() => window.location.reload(), 1500); return; }
      if (!res.ok) {
        const msg = (body && (body.error || body.message)) || 'Error inesperado';
        setError(res.status === 403 ? 'No tienes permiso para ver el historial.' : `No se pudo consultar el historial (${res.status}): ${msg}`);
        rows = []; loadedOnce = true; render(); return;
      }
      rows = Array.isArray(body && body.items) ? body.items : [];
      canDelete = !!(body && body.canDelete);
      const live = new Set(rows.map(keyOf)); [...selected].forEach((k) => { if (!live.has(k)) selected.delete(k); });
      loadedOnce = true;
    } catch (e) {
      if (mine !== seq) return;
      setError(e.name === 'AbortError' ? 'La consulta tardó demasiado. Intenta de nuevo.' : 'No se pudo contactar al servicio. Verifica tu conexión.');
      rows = []; loadedOnce = true;
    } finally {
      clearTimeout(timer);
      if (mine === seq) { setLoading(false); render(); }
    }
  }

  /* ---------- exportar CSV ---------- */
  function csvCell(v) {
    let s = Array.isArray(v) ? v.join(' ') : String(v == null ? '' : v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;          // evita inyección de fórmulas al abrir en Excel
    return '"' + s.replace(/"/g, '""') + '"';
  }
  function exportCsv() {
    const marked = selectedVisible();
    const list = marked.length ? marked : visibleRows(); if (!list.length) return;
    const head = ['fecha_lima', 'instance_id', 'account_id', 'region', 'estado', 'solicitado_por', 'motivo',
      'sg_antes', 'perfil_antes', 'proteccion_terminacion_antes', 'sg_despues', 'perfil_despues',
      'sg_aislamiento', 'snapshots', 'error', 'id_ejecucion'];
    const lines = [head.join(',')].concat(list.map((r) => {
      const b = r.before || {}, a = r.after || {};
      return [r.timestamp_lima, r.instance_id, r.account_id, r.region, r.status, r.requested_by, r.reason,
        sgText(b.securityGroups), b.instanceProfile || '', hasSnapshot(b) ? (b.terminationProtection ? 'si' : 'no') : '',
        sgText(a.securityGroups), a.instanceProfile || '',
        r.isolation_sg, r.snapshots, r.error, r.request_id].map(csvCell).join(',');
    }));
    const blob = new Blob(['﻿' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' });
    const a = document.createElement('a');
    const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
    a.href = URL.createObjectURL(blob); a.download = `historial-aislamientos-${stamp}.csv`;
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  /* ---------- arranque ---------- */
  document.addEventListener('DOMContentLoaded', () => {
    if (!$('tabHistory')) return;
    $('tabIsolate').addEventListener('click', () => selectTab('isolate'));
    $('tabHistory').addEventListener('click', () => selectTab('history'));
    $('histForm').addEventListener('submit', (ev) => { ev.preventDefault(); load(); });
    $('histRefresh').addEventListener('click', () => load());
    $('histStatus').addEventListener('change', render);
    $('histCsv').addEventListener('click', exportCsv);
    $('histDelete').addEventListener('click', askDelete);
    $('histDelYes').addEventListener('click', deleteSelected);
    $('histDelNo').addEventListener('click', () => { show($('histDelConfirm'), false); $('histDelete').focus(); });
    $('histSelAll').addEventListener('change', () => {
      const on = $('histSelAll').checked;
      visibleRows().forEach((r) => (on ? selected.add(keyOf(r)) : selected.delete(keyOf(r))));
      render();
    });
    $('histSelClear').addEventListener('click', () => { selected.clear(); render(); });
    $('histClear').addEventListener('click', () => { $('histQuery').value = ''; $('histClear').hidden = true; load(); });
    $('histQuery').addEventListener('input', () => { $('histClear').hidden = !$('histQuery').value; });

    /* Botón "Ver en el historial" en la tarjeta de resultado (eventos que emite app.js) */
    const link = $('viewInHistory');
    document.addEventListener('isolation:start', () => { link.hidden = true; });
    document.addEventListener('isolation:result', (ev) => {
      const d = ev.detail || {};
      loadedOnce = false;                                   // fuerza recargar al abrir la pestaña
      link.hidden = ['ERROR DE RED', 'SIN RESPUESTA'].includes(d.label) || !d.instanceId;   // esos intentos pueden no haber llegado a AWS
      link.dataset.instance = d.instanceId || '';
    });
    link.addEventListener('click', () => {
      $('histQuery').value = link.dataset.instance || '';
      $('histClear').hidden = !$('histQuery').value;
      selectTab('history'); load();
    });
  });
})();
