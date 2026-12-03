// ScamCheck UI interactions (preview mode)
(function () {
  'use strict';

  const $ = (sel, ctx = document) => ctx.querySelector(sel);
  const $$ = (sel, ctx = document) => Array.from(ctx.querySelectorAll(sel));

  // Mobile sidebar
  const sidebar = $('#sidebar');
  const menuBtn = $('#mobileMenuBtn');
  const overlay = $('#sidebarOverlay');
  function closeSidebar() {
    sidebar?.classList.remove('open');
    overlay?.classList.remove('visible');
    menuBtn?.setAttribute('aria-expanded', 'false');
  }
  menuBtn?.addEventListener('click', () => {
    const open = sidebar.classList.toggle('open');
    overlay.classList.toggle('visible', open);
    menuBtn.setAttribute('aria-expanded', String(open));
  });
  overlay?.addEventListener('click', closeSidebar);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeSidebar(); });

  // Scanner type tabs
  const tabs = $$('.scan-tab');
  const panels = $$('.scan-panel');
  const scanTypeInput = $('#scanTypeInput');
  tabs.forEach((tab) => {
    tab.addEventListener('click', () => {
      const type = tab.dataset.type;
      tabs.forEach((t) => { t.classList.remove('active'); t.setAttribute('aria-selected', 'false'); });
      tab.classList.add('active');
      tab.setAttribute('aria-selected', 'true');
      panels.forEach((p) => p.classList.toggle('active', p.dataset.panel === type));
      if (scanTypeInput) scanTypeInput.value = type;
      const url = new URL(window.location.href);
      url.searchParams.set('type', type);
      window.history.replaceState({}, '', url);
    });
  });

  // Scan form validation (UI-level)
  const scanForm = $('#scanForm');
  scanForm?.addEventListener('submit', (e) => {
    const type = scanTypeInput?.value || 'url';
    const field = $(`[data-panel="${type}"] .field-input`);
    if (field && !field.value.trim()) {
      e.preventDefault();
      field.focus();
      field.style.borderColor = 'rgba(240,120,172,0.8)';
      setTimeout(() => { field.style.borderColor = ''; }, 1200);
    }
  });

  // Settings (localStorage)
  const SETTINGS_KEY = 'scamcheck_settings';
  const defaults = { compactMode: false, reduceGlow: false, showSampleBanners: true };
  function loadSettings() {
    try { return { ...defaults, ...JSON.parse(localStorage.getItem(SETTINGS_KEY) || '{}') }; }
    catch { return { ...defaults }; }
  }
  function applySettings(s) {
    document.body.classList.toggle('compact-mode', !!s.compactMode);
    document.body.classList.toggle('reduce-glow', !!s.reduceGlow);
    document.body.classList.toggle('hide-sample-banners', !s.showSampleBanners);
  }
  const settings = loadSettings();
  applySettings(settings);

  const settingsForm = $('#settingsForm');
  if (settingsForm) {
    $('#compactMode').checked = !!settings.compactMode;
    $('#reduceGlow').checked = !!settings.reduceGlow;
    $('#showSampleBanners').checked = !!settings.showSampleBanners;
    const status = $('#settingsStatus');
    settingsForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const next = {
        compactMode: $('#compactMode').checked,
        reduceGlow: $('#reduceGlow').checked,
        showSampleBanners: $('#showSampleBanners').checked,
      };
      localStorage.setItem(SETTINGS_KEY, JSON.stringify(next));
      applySettings(next);
      if (status) { status.textContent = 'Tersimpan.'; setTimeout(() => status.textContent = '', 1800); }
    });
    $('#resetSettings')?.addEventListener('click', () => {
      localStorage.removeItem(SETTINGS_KEY);
      $('#compactMode').checked = defaults.compactMode;
      $('#reduceGlow').checked = defaults.reduceGlow;
      $('#showSampleBanners').checked = defaults.showSampleBanners;
      applySettings(defaults);
      if (status) { status.textContent = 'Dikembalikan ke pengaturan awal.'; setTimeout(() => status.textContent = '', 1800); }
    });
  }
})();
