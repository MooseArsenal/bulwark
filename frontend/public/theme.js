// Applies the saved light/dark choice before the page paints. Loaded as a
// blocking <script src> from <head>, from this origin, so a strict
// Content-Security-Policy (no inline scripts) can allow it.
(function () {
  'use strict';
  var KEY = 'bulwark-theme';
  function saved() {
    try { return localStorage.getItem(KEY) === 'dark' ? 'dark' : 'light'; } catch (e) { return 'light'; }
  }
  function apply(t) {
    if (t === 'dark') document.documentElement.setAttribute('data-theme', 'dark');
    else document.documentElement.removeAttribute('data-theme');
  }
  apply(saved());
  window.bulwarkTheme = {
    current: function () {
      return document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
    },
    set: function (t) {
      var next = t === 'dark' ? 'dark' : 'light';
      try { localStorage.setItem(KEY, next); } catch (e) { /* private mode: lasts for this page only */ }
      apply(next);
      try { window.dispatchEvent(new CustomEvent('bulwark-theme', { detail: next })); } catch (e) { /* old browser */ }
      return next;
    },
    toggle: function () {
      return this.set(this.current() === 'dark' ? 'light' : 'dark');
    },
  };
}());
