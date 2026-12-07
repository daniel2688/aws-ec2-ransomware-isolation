/* Mejoras de interfaz: tema claro/oscuro, validación visual en vivo y contador. No toca la lógica de seguridad. */
(function () {
  'use strict';
  var KEY = 'ui-theme';
  var root = document.documentElement;

  function stored() { try { return localStorage.getItem(KEY); } catch (e) { return null; } }
  function persist(v) { try { localStorage.setItem(KEY, v); } catch (e) { /* sin almacenamiento */ } }
  function systemDark() { return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches; }
  function apply(theme) { root.setAttribute('data-theme', theme); }

  // Se aplica de inmediato (script en <head>) para evitar el parpadeo al cargar
  apply(stored() || (systemDark() ? 'dark' : 'light'));

  document.addEventListener('DOMContentLoaded', function () {
    var $ = function (id) { return document.getElementById(id); };

    /* ----- Selector de tema ----- */
    var themeBtn = $('themeBtn');
    if (themeBtn) {
      themeBtn.addEventListener('click', function () {
        var next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
        apply(next); persist(next);
        themeBtn.setAttribute('aria-pressed', String(next === 'dark'));
      });
      themeBtn.setAttribute('aria-pressed', String(root.getAttribute('data-theme') === 'dark'));
    }

    /* ----- ID de instancia: validación visual en vivo ----- */
    var RE = /^i-[0-9a-f]{8,17}$/;
    var inst = $('instanceId');
    var wrap = inst && inst.closest('.input-wrap');
    function checkInstance() {
      if (!inst || !wrap) return;
      var v = inst.value.trim().toLowerCase();
      wrap.classList.toggle('is-valid', RE.test(v));
      wrap.classList.toggle('is-invalid', v.length > 2 && !RE.test(v) && document.activeElement !== inst);
    }
    if (inst) {
      inst.addEventListener('input', checkInstance);
      inst.addEventListener('blur', checkInstance);
      inst.addEventListener('focus', checkInstance);
    }

    /* ----- Contador del motivo ----- */
    var reason = $('reason'), count = $('reasonCount');
    function updateCount() {
      if (!reason || !count) return;
      var n = reason.value.length, max = reason.maxLength > 0 ? reason.maxLength : 300;
      count.textContent = n + ' / ' + max;
      count.classList.toggle('near', n > max * 0.9);
    }
    if (reason) { reason.addEventListener('input', updateCount); updateCount(); }
  });
})();
