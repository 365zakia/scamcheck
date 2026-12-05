// ScamCheck UI interactions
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
      if (tab.disabled || tab.getAttribute('aria-disabled') === 'true') return;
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

  // Scan form validation, loading state, and double-submit prevention
  const scanForm = $('#scanForm');
  const scanSubmitBtn = $('#scanSubmitBtn');
  const scanError = $('#scanError');
  const urlField = $('#urlInput');
  let submitting = false;

  function setScanError(message) {
    if (scanError) scanError.textContent = message || '';
  }

  function validateUrlInput(value) {
    const text = (value || '').trim();
    if (!text) return { ok: false, message: 'URL tidak boleh kosong.' };
    if (text.length > 2048) return { ok: false, message: 'URL melebihi batas 2048 karakter.' };
    if (/\s/.test(text)) return { ok: false, message: 'URL tidak boleh mengandung spasi.' };
    if (/[\u0000-\u001f\u007f]/.test(text)) return { ok: false, message: 'URL mengandung karakter kontrol yang tidak valid.' };

    const scheme = text.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
    if (scheme && !/^https?:\/\//i.test(text) && !scheme[1].includes('.')) {
      return { ok: false, message: 'Gunakan hanya skema http:// atau https://.' };
    }

    const withoutScheme = text.replace(/^(?:https?:)?\/\//i, '');
    const authority = withoutScheme.split(/[/?#]/, 1)[0];
    const hostPort = authority.split('@').pop();
    let host = hostPort;
    if (hostPort.startsWith('[')) {
      const closingBracket = hostPort.indexOf(']');
      host = closingBracket > 0 ? hostPort.slice(1, closingBracket) : hostPort;
    } else {
      host = hostPort.split(':')[0];
    }
    if (!host) return { ok: false, message: 'Masukkan hostname atau domain yang valid.' };

    const isIpv4 = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host);
    const isIpv6 = host.includes(':');
    if (!host.includes('.') && !isIpv4 && !isIpv6) {
      return { ok: false, message: 'Masukkan domain lengkap, misalnya example.com.' };
    }

    return { ok: true, message: '' };
  }

  if (urlField) {
    urlField.addEventListener('input', () => {
      urlField.style.borderColor = '';
      setScanError('');
    });
  }

  scanForm?.addEventListener('submit', (e) => {
    if (submitting) {
      e.preventDefault();
      return;
    }

    const type = scanTypeInput?.value || 'url';
    if (type !== 'url') {
      e.preventDefault();
      setScanError('Hanya pemindaian URL yang tersedia pada tahap ini.');
      return;
    }

    const result = validateUrlInput(urlField ? urlField.value : '');
    if (!result.ok) {
      e.preventDefault();
      setScanError(result.message);
      urlField?.focus();
      if (urlField) {
        urlField.style.borderColor = 'rgba(240,120,172,0.8)';
        setTimeout(() => { urlField.style.borderColor = ''; }, 1200);
      }
      return;
    }

    setScanError('');
    submitting = true;
    scanForm.setAttribute('aria-busy', 'true');
    if (scanSubmitBtn) {
      scanSubmitBtn.disabled = true;
      scanSubmitBtn.classList.add('is-loading');
      scanSubmitBtn.setAttribute('aria-busy', 'true');
      const label = $('.btn-label', scanSubmitBtn);
      if (label) label.textContent = 'Menganalisis...';
    }
  });

  window.addEventListener('pageshow', () => {
    submitting = false;
    if (scanForm) scanForm.removeAttribute('aria-busy');
    if (scanSubmitBtn) {
      scanSubmitBtn.disabled = false;
      scanSubmitBtn.classList.remove('is-loading');
      scanSubmitBtn.removeAttribute('aria-busy');
      const label = $('.btn-label', scanSubmitBtn);
      if (label) label.textContent = 'Analisis URL';
    }
  });

  // Scam Intelligence (search + filter + empty state)
  const intelSearch = $('#intelSearch');
  const intelFilter = $('#intelCategoryFilter');
  const intelGrid = $('#intelGrid');
  const intelCards = $$('.intel-card[data-category-id]');
  const intelEmpty = $('#intelEmptyState');
  const intelCount = $('#intelResultCount');
  const intelReset = $('#intelReset');
  function applyIntelFilters() {
    if (!intelGrid || !intelCards.length) return;
    const q = (intelSearch?.value || '').trim().toLowerCase();
    const category = intelFilter?.value || 'all';
    let visible = 0;
    intelCards.forEach((card) => {
      const haystack = (card.dataset.search || card.textContent || '').toLowerCase();
      const matchQuery = !q || haystack.includes(q);
      const matchCategory = category === 'all' || card.dataset.categoryId === category;
      const show = matchQuery && matchCategory;
      card.hidden = !show;
      card.style.display = show ? '' : 'none';
      if (show) visible += 1;
    });
    if (intelCount) intelCount.textContent = visible + ' kategori ditampilkan';
    if (intelEmpty) intelEmpty.hidden = visible !== 0;
  }
  intelSearch?.addEventListener('input', applyIntelFilters);
  intelFilter?.addEventListener('change', applyIntelFilters);
  intelReset?.addEventListener('click', () => {
    if (intelSearch) intelSearch.value = '';
    if (intelFilter) intelFilter.value = 'all';
    applyIntelFilters();
    intelSearch?.focus();
  });
  applyIntelFilters();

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
