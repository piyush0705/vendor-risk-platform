// Shared chart helpers
window.RISK_COLOURS = {Critical:'#b91c1c', High:'#ea580c', Medium:'#ca8a04', Low:'#16a34a', Unrated:'#94a3b8'};
window.PALETTE = ['#1d4ed8','#0891b2','#7c3aed','#db2777','#059669','#d97706','#4f46e5','#0d9488','#9333ea','#64748b'];
if (window.Chart) {
  Chart.defaults.font.family = "system-ui,-apple-system,'Segoe UI',Roboto,sans-serif";
  Chart.defaults.font.size = 11;
  Chart.defaults.plugins.legend.labels.boxWidth = 12;
  Chart.defaults.maintainAspectRatio = false;
}
window.eur = function (v) {
  if (Math.abs(v) >= 1e6) return '€' + (v / 1e6).toFixed(2) + 'M';
  if (Math.abs(v) >= 1e3) return '€' + (v / 1e3).toFixed(0) + 'k';
  return '€' + Math.round(v);
};
document.addEventListener('DOMContentLoaded', function () {
  document.querySelectorAll('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (e) { if (!confirm(f.dataset.confirm)) e.preventDefault(); });
  });
  document.querySelectorAll('[data-copy]').forEach(function (b) {
    b.addEventListener('click', function () {
      navigator.clipboard.writeText(document.querySelector(b.dataset.copy).value);
      b.innerHTML = '<i class="bi bi-check2"></i> Copied';
    });
  });
});
// Wrap long chart labels into multiple lines (Chart.js accepts string arrays)
window.wrapLabel = function (s, max) {
  max = max || 16; const words = String(s).split(' '); const lines = []; let cur = '';
  words.forEach(function (w) { if ((cur + ' ' + w).trim().length > max && cur) { lines.push(cur); cur = w; } else { cur = (cur + ' ' + w).trim(); } });
  if (cur) lines.push(cur); return lines;
};
