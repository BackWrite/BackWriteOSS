(function () {
  if (window.__bwBridge) return;
  window.__bwBridge = true;
  var isMac = /Mac/i.test(navigator.platform || '');
  function mark() {
    if (!document.documentElement) return;
    document.documentElement.classList.add('bw-desktop-shell');
    if (isMac) document.documentElement.classList.add('bw-native-controls');
  }
  window.bwDesktopControl = function (action) {
    try { window.ipc.postMessage(String(action)); return true; } catch (e) { return false; }
  };
  var style = document.createElement('style');
  style.textContent = '.bw-resize-handle{display:none!important;pointer-events:none!important}' +
    'html.bw-native-controls .window-controls{display:none!important}' +
    '[data-window-drag]{user-select:none;-webkit-user-select:none}' +
    '[data-window-drag] input,[data-window-drag] textarea{user-select:text;-webkit-user-select:text}';
  (document.head || document.documentElement).appendChild(style);

  var EDGE = 6;
  function edgeDir(e) {
    if (isMac) return '';
    var w = window.innerWidth, h = window.innerHeight, x = e.clientX, y = e.clientY;
    var n = y < EDGE, s = y > h - EDGE, west = x < EDGE, east = x > w - EDGE;
    return (n ? 'n' : s ? 's' : '') + (west ? 'w' : east ? 'e' : '');
  }
  var cursors = { n: 'ns-resize', s: 'ns-resize', e: 'ew-resize', w: 'ew-resize', ne: 'nesw-resize', sw: 'nesw-resize', nw: 'nwse-resize', se: 'nwse-resize' };
  document.addEventListener('mousemove', function (e) {
    var d = edgeDir(e);
    document.documentElement.style.cursor = d ? cursors[d] : '';
  }, true);

  function excluded(t) { return !!(t && t.closest && t.closest('input,textarea,select,.bw-select,[data-no-drag],.window-controls')); }
  function isControl(t) { return !!(t && t.closest && t.closest('button,input,textarea,select,a,[role="button"],.bw-select,[data-no-drag],.window-controls')); }
  var pending = null, suppress = false, suppressTimer = 0;

  document.addEventListener('mousedown', function (e) {
    if (e.button !== 0) return;
    var d = edgeDir(e);
    if (d) { e.preventDefault(); window.bwDesktopControl('resize:' + d); return; }
    if (isMac) return;
    var t = e.target;
    if (!t || !t.closest) return;
    var drag = t.closest('[data-window-drag]');
    if (!drag || excluded(t)) return;
    if (!isControl(t)) {
      if (e.detail === 2) {
        e.preventDefault();
        window.bwDesktopControl('maximize');
      } else {
        window.bwDesktopControl('drag');
      }
      return;
    }
    pending = { x: e.clientX, y: e.clientY, immediate: false };
  }, true);
  document.addEventListener('mousemove', function (e) {
    if (!pending) return;
    var dx = e.clientX - pending.x, dy = e.clientY - pending.y;
    if (dx * dx + dy * dy < (pending.immediate ? 9 : 36)) return;
    pending = null;
    suppress = true;
    if (suppressTimer) clearTimeout(suppressTimer);
    suppressTimer = setTimeout(function () { suppress = false; }, 450);
    window.bwDesktopControl('drag');
  }, true);
  document.addEventListener('mouseup', function () { pending = null; }, true);
  document.addEventListener('click', function (e) {
    if (!suppress) return;
    suppress = false;
    e.preventDefault(); e.stopPropagation();
  }, true);
  document.addEventListener('dblclick', function (e) {
    var t = e.target;
    if (!t || !t.closest || isMac) return;
    if (t.closest('[data-window-drag]') && !isControl(t)) { e.preventDefault(); window.bwDesktopControl('maximize'); }
  }, true);
  window.addEventListener('keydown', function (e) { if (e.key === 'F11') window.bwDesktopControl('fullscreen'); });
  mark();
  document.addEventListener('DOMContentLoaded', mark);
  window.addEventListener('load', mark);
})();
