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
  const saveHistory = $('#saveHistory');
  let saveHistoryTouched = false;

  saveHistory?.addEventListener('change', () => { saveHistoryTouched = true; });

  function activeType() {
    return scanTypeInput?.value || 'url';
  }

  function activeTab() {
    return tabs.find((tab) => tab.dataset.type === activeType());
  }

  function updateSubmitLabel(labelOverride) {
    const label = scanSubmitBtn ? $('.btn-label', scanSubmitBtn) : null;
    if (label) label.textContent = labelOverride || activeTab()?.dataset.label || 'Analisis';
  }

  function setType(type, updateQuery = true) {
    tabs.forEach((t) => {
      const on = t.dataset.type === type;
      t.classList.toggle('active', on);
      t.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    panels.forEach((p) => {
      const on = p.dataset.panel === type;
      p.classList.toggle('active', on);
      p.setAttribute('aria-hidden', on ? 'false' : 'true');
    });
    if (scanTypeInput) scanTypeInput.value = type;
    if (saveHistory && !saveHistoryTouched) saveHistory.checked = type === 'url';
    updateSubmitLabel();
    setScanError('');
    if (updateQuery) {
      const url = new URL(window.location.href);
      url.searchParams.set('type', type);
      window.history.replaceState({}, '', url);
    }
  }

  tabs.forEach((tab) => {
    tab.addEventListener('click', () => {
      if (tab.disabled || tab.getAttribute('aria-disabled') === 'true') return;
      setType(tab.dataset.type);
    });
  });

  // Scan form validation, loading state, and double-submit prevention
  const scanForm = $('#scanForm');
  const scanSubmitBtn = $('#scanSubmitBtn');
  const scanError = $('#scanError');
  const urlField = $('#urlInput');
  const emailField = $('#emailInput');
  const messageField = $('#messageInput');
  let submitting = false;

  function setScanError(message) {
    if (scanError) scanError.textContent = message || '';
  }

  function validateUrlInput(value) {
    const text = (value || '').trim();
    if (!text) return { ok: false, message: 'URL tidak boleh kosong.', field: urlField };
    if (text.length > 2048) return { ok: false, message: 'URL melebihi batas 2048 karakter.', field: urlField };
    if (/\s/.test(text)) return { ok: false, message: 'URL tidak boleh mengandung spasi.', field: urlField };
    if (/[\u0000-\u001f\u007f]/.test(text)) return { ok: false, message: 'URL mengandung karakter kontrol yang tidak valid.', field: urlField };

    const scheme = text.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
    if (scheme && !/^https?:\/\//i.test(text) && !scheme[1].includes('.')) {
      return { ok: false, message: 'Gunakan hanya skema http:// atau https://.', field: urlField };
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
    if (!host) return { ok: false, message: 'Masukkan hostname atau domain yang valid.', field: urlField };

    const isIpv4 = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host);
    const isIpv6 = host.includes(':');
    if (!host.includes('.') && !isIpv4 && !isIpv6) {
      return { ok: false, message: 'Masukkan domain lengkap, misalnya example.com.', field: urlField };
    }

    return { ok: true, message: '' };
  }

  function validateEmailInput() {
    const sender = ($('#emailSender')?.value || '').trim();
    const subject = ($('#emailSubject')?.value || '').trim();
    const body = (emailField?.value || '').trim();
    if (!sender && !subject && !body) {
      return { ok: false, message: 'Isi email, subject, atau alamat pengirim terlebih dahulu.', field: emailField };
    }
    if (sender) {
      const bracket = sender.match(/<([^>]+)>/);
      const address = (bracket ? bracket[1] : sender).trim();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(address)) {
        return { ok: false, message: 'Alamat pengirim tidak valid.', field: $('#emailSender') };
      }
    }
    if (sender.length + subject.length + body.length > 5000) {
      return { ok: false, message: 'Total input email melebihi 5000 karakter.', field: emailField };
    }
    return { ok: true, message: '' };
  }

  function validateMessageInput() {
    const sender = ($('#messageSender')?.value || '').trim();
    const text = (messageField?.value || '').trim();
    if (!text) {
      return { ok: false, message: 'Isi pesan tidak boleh kosong.', field: messageField };
    }
    if (sender.length + text.length > 5000) {
      return { ok: false, message: 'Total input pesan melebihi 5000 karakter.', field: messageField };
    }
    return { ok: true, message: '' };
  }

  $$('.field-input').forEach((field) => {
    field.addEventListener('input', () => {
      field.style.borderColor = '';
      setScanError('');
    });
  });

  scanForm?.addEventListener('submit', (e) => {
    if (submitting) {
      e.preventDefault();
      return;
    }

    const type = activeType();
    let result;
    if (type === 'email') result = validateEmailInput();
    else if (type === 'message') result = validateMessageInput();
    else result = validateUrlInput(urlField ? urlField.value : '');

    if (!result.ok) {
      e.preventDefault();
      setScanError(result.message);
      result.field?.focus();
      if (result.field) {
        result.field.style.borderColor = 'rgba(240,120,172,0.8)';
        setTimeout(() => { result.field.style.borderColor = ''; }, 1200);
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
      updateSubmitLabel('Menganalisis...');
    }
  });

  window.addEventListener('pageshow', () => {
    submitting = false;
    if (scanForm) scanForm.removeAttribute('aria-busy');
    if (scanSubmitBtn) {
      scanSubmitBtn.disabled = false;
      scanSubmitBtn.classList.remove('is-loading');
      scanSubmitBtn.removeAttribute('aria-busy');
      updateSubmitLabel();
    }
  });

  updateSubmitLabel();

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
