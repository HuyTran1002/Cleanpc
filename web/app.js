/**
 * app.js - Frontend Controller for CleanPC Master
 * Handles state, responsive user interactions, live polling, and API requests.
 */

// Global State
const state = {
  systemOverview: null,
  memoryStatus: null,
  memoryPollTimer: null,
  disksSmart: [],
  junkCategories: [],
  selectedJunkCategories: new Set(),
  duplicateResults: [],
  selectedDuplicatePaths: new Set(),
  largeFiles: [],
  isScanningDuplicates: false,
  duplicatePollTimer: null,
  tuningStatus: null,
  isTuningBusy: false,
  tuningPollTimer: null,
  aiProfile: 'balanced',
  aiAnalysis: null,
  selectedAiFindingIds: new Set(),
  isAiBusy: false
};

// -----------------------------------------------------------------------------
// Initialization
// -----------------------------------------------------------------------------
function initApp() {
  setupNavigation();
  setupEventListeners();
  loadSystemOverview();
  loadAutostartConfig();
  loadMemoryDaemonConfig();
  if (document.hidden && window.__setCleanPCBgPaused) {
    window.__setCleanPCBgPaused(true);
  }
}

window.addEventListener('pywebviewready', () => {
  console.log('[CleanPC] PyWebView Native API đã kết nối.');
});

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initApp);
} else {
  initApp();
}

// Toast Notifications with Anti-Duplication Protection
const recentToasts = new Map();

function showToast(message, type = 'info') {
  if (!message) return;
  const now = Date.now();
  const key = `${type}:${message.trim()}`;
  
  // Suppress identical notification within 2.5 seconds
  if (recentToasts.has(key) && (now - recentToasts.get(key) < 2500)) {
    return;
  }
  recentToasts.set(key, now);

  const container = document.getElementById('toast-container');
  if (!container) return;

  // Prevent notification flooding - keep maximum 3 visible
  while (container.children.length >= 3) {
    container.removeChild(container.firstChild);
  }
  
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  
  let iconSvg = '';
  if (type === 'success') {
    iconSvg = '<svg style="width:18px;height:18px;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>';
  } else if (type === 'danger') {
    iconSvg = '<svg style="width:18px;height:18px;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>';
  } else {
    iconSvg = '<svg style="width:18px;height:18px;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>';
  }
  
  toast.innerHTML = `${iconSvg}<span>${message}</span>`;
  container.appendChild(toast);
  
  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateX(100%)';
    toast.style.transition = 'all 0.3s ease';
    setTimeout(() => toast.remove(), 300);
  }, 4000);
}

// -----------------------------------------------------------------------------
// Navigation & Tabs
// -----------------------------------------------------------------------------
function setupNavigation() {
  const navItems = document.querySelectorAll('.nav-item');
  const tabPanes = document.querySelectorAll('.tab-pane');

  navItems.forEach(item => {
    item.addEventListener('click', () => {
      const targetTabId = item.getAttribute('data-tab');
      if (!targetTabId) return;

      navItems.forEach(i => i.classList.remove('active'));
      tabPanes.forEach(p => p.classList.remove('active'));

      item.classList.add('active');
      const targetPane = document.getElementById(targetTabId);
      if (targetPane) {
        targetPane.classList.add('active');
      }

      // Proactive loading when entering tabs
      if (targetTabId === 'tab-memory') {
        loadMemoryStatus();
        loadMemoryDaemonConfig();
        if (!state.memoryPollTimer) {
          state.memoryPollTimer = setInterval(loadMemoryStatus, 1500);
        }
      } else {
        if (state.memoryPollTimer) {
          clearInterval(state.memoryPollTimer);
          state.memoryPollTimer = null;
        }
      }

      if (targetTabId === 'tab-optimizer' && state.disksSmart.length === 0) {
        loadDisksSmart();
      }

      if (targetTabId === 'tab-junk' && state.junkCategories.length === 0) {
        scanJunkCategories();
      }

      if (targetTabId === 'tab-tuning') {
        if (state.tuningStatus) {
          renderTuningView(state.tuningStatus);
        }
        runAiSmartScan(true);
        if (!state.tuningPollTimer) {
          state.tuningPollTimer = setInterval(pollTuningTelemetry, 3000);
        }
      } else {
        if (state.tuningPollTimer) {
          clearInterval(state.tuningPollTimer);
          state.tuningPollTimer = null;
        }
      }
    });
  });

  // Quick path shortcut buttons in Duplicate Tab
  document.querySelectorAll('.quick-path-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const path = btn.getAttribute('data-path');
      document.getElementById('dup-target-dir').value = path;
      showToast(`Đã chọn phạm vi quét: ${path}`, 'info');
    });
  });

  // Quick path shortcut buttons in Large Files Tab
  document.querySelectorAll('.quick-large-path-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const path = btn.getAttribute('data-path');
      document.getElementById('large-target-dir').value = path;
      showToast(`Đã chọn phạm vi tìm tệp lớn: ${path}`, 'info');
    });
  });

  // Browse Folder Buttons
  const bindBrowseFolder = (btnId, inputId) => {
    const btn = document.getElementById(btnId);
    const input = document.getElementById(inputId);
    if (!btn || !input) return;
    btn.addEventListener('click', async () => {
      try {
        const res = await fetch('/api/system/choose_folder', { method: 'POST' });
        const d = await res.json();
        if (d.success && d.path) {
          input.value = d.path;
          showToast(`Đã chọn thư mục: ${d.path}`, 'info');
        }
      } catch (e) {
        showToast(`Không thể mở hộp thoại chọn thư mục: ${e.message}`, 'warning');
      }
    });
  };
  bindBrowseFolder('btn-browse-dup-folder', 'dup-target-dir');
  bindBrowseFolder('btn-browse-large-folder', 'large-target-dir');
}

// -----------------------------------------------------------------------------
// System Overview & Dashboard
// -----------------------------------------------------------------------------
async function loadSystemOverview() {
  try {
    const res = await fetch('/api/system/overview');
    if (!res.ok) throw new Error("Không thể tải thông tin hệ thống");
    const data = await res.json();
    state.systemOverview = data;

    // Render Admin Badge
    const adminBadge = document.getElementById('admin-badge');
    const adminText = document.getElementById('admin-badge-text');
    const btnRestartAdmin = document.getElementById('btn-restart-admin');

    if (data.admin) {
      adminBadge.className = 'badge badge-admin';
      adminText.textContent = 'Quyền: Administrator (Đầy đủ)';
      btnRestartAdmin.style.display = 'none';
    } else {
      adminBadge.className = 'badge badge-user';
      adminText.textContent = 'Quyền: Tiêu chuẩn (Standard)';
      btnRestartAdmin.style.display = 'inline-flex';
    }

    // Render Drives Grid
    renderDrivesGrid(data.drives);
    syncAdaptiveDriveTargets(data.drives);

    // Update Quick Clean Estimates
    document.getElementById('quick-recycle-estimate').textContent = data.recycle_bin.total_formatted;
    const quickJunkEl = document.getElementById('quick-junk-estimate');
    if (state.junkCategories && state.junkCategories.length > 0) {
      const totalJunkBytes = state.junkCategories.reduce((sum, c) => sum + (c.total_bytes || 0), 0);
      quickJunkEl.textContent = formatBytes(totalJunkBytes);
    } else {
      quickJunkEl.textContent = 'Chưa quét';
    }

  } catch (err) {
    console.warn(`[CleanPC] Đang chờ kết nối máy chủ (${err.message}), thử lại sau 1.5s...`);
    setTimeout(loadSystemOverview, 1500);
  }
}

let _driveTargetsInitialized = false;
function syncAdaptiveDriveTargets(drives) {
  const list = drives || [];
  const roots = list.map(d => d.root).filter(Boolean);
  const hasD = list.some(d => d.letter === 'D');
  const allPaths = roots.length > 0 ? roots.join(', ') : 'C:\\';
  const defaultLarge = hasD ? 'D:\\' : (roots[0] || 'C:\\');

  if (!_driveTargetsInitialized) {
    _driveTargetsInitialized = true;
    const dupInput = document.getElementById('dup-target-dir');
    if (dupInput) dupInput.value = allPaths;
    const largeInput = document.getElementById('large-target-dir');
    if (largeInput) largeInput.value = defaultLarge;
  }

  document.querySelectorAll('.quick-path-btn, .quick-large-path-btn').forEach(btn => {
    const p = btn.getAttribute('data-path') || '';
    if (p.includes(',')) {
      if (roots.length <= 1) {
        btn.style.display = 'none';
      } else {
        btn.style.display = '';
        btn.setAttribute('data-path', allPaths);
        const labels = list.map(d => `${d.letter}:`).join(' & ');
        btn.textContent = `✨ Tất cả ổ (${labels})`;
      }
    } else if (p.toUpperCase().startsWith('D:')) {
      btn.style.display = hasD ? '' : 'none';
    }
  });
}

function renderDrivesGrid(drives) {
  const container = document.getElementById('drives-grid');
  if (!drives || drives.length === 0) {
    container.innerHTML = '<div class="card">Không tìm thấy ổ đĩa nào.</div>';
    return;
  }

  container.innerHTML = drives.map(drive => {
    const isC = drive.letter === 'C';
    let progressClass = '';
    if (drive.used_percent > 85) progressClass = 'danger';
    else if (drive.used_percent > 70) progressClass = 'warning';

    return `
      <div class="card drive-card ${isC ? 'is-c' : 'is-d'}">
        <div class="drive-card-header">
          <div class="drive-name">
            <span class="drive-letter">Ổ ${drive.letter}:</span>
            <span class="drive-tag">${drive.media_type}</span>
          </div>
          <span style="font-size: 0.82rem; color: var(--text-muted);">${drive.name}</span>
        </div>

        <div class="drive-details">
          <div>
            <div class="drive-used">${drive.used_formatted}</div>
            <div class="drive-total">trên tổng số ${drive.total_formatted}</div>
          </div>
          <div class="drive-free">
            Còn trống: ${drive.free_formatted}
          </div>
        </div>

        <div class="progress-container">
          <div class="progress-bar ${progressClass}" style="width: ${drive.used_percent}%;"></div>
        </div>

        <div class="drive-card-footer">
          <span>Đã sử dụng: <strong>${drive.used_percent}%</strong></span>
          <span>Thùng rác: ${drive.recycle_bin.size_formatted} (${drive.recycle_bin.items} tệp)</span>
        </div>
      </div>
    `;
  }).join('');
}

// -----------------------------------------------------------------------------
// System Junk Cleaner
// -----------------------------------------------------------------------------
async function scanJunkCategories() {
  const listContainer = document.getElementById('junk-categories-list');
  const btnScan = document.getElementById('btn-scan-junk');
  btnScan.disabled = true;
  btnScan.innerHTML = `<span class="pulse-dot"></span> Đang quét hệ thống...`;

  listContainer.innerHTML = `
    <div class="card" style="text-align: center; padding: 40px;">
      <div class="pulse-dot" style="margin: 0 auto 16px auto; width: 14px; height: 14px;"></div>
      <div style="font-weight: 700; font-size: 1.1rem; color: var(--primary);">Đang phân tích các danh mục rác...</div>
      <div style="color: var(--text-muted); font-size: 0.85rem; margin-top: 6px;">Quét bộ nhớ đệm, tệp tạm thời, crash dumps và cache lập trình...</div>
    </div>
  `;

  try {
    const res = await fetch('/api/junk/scan', { method: 'POST' });
    const data = await res.json();
    state.junkCategories = data.categories || [];

    // Reset selection and pre-select default checked items
    state.selectedJunkCategories.clear();
    state.junkCategories.forEach(cat => {
      if (cat.default_checked && cat.total_bytes > 0) {
        state.selectedJunkCategories.add(cat.id);
      }
    });

    renderJunkList();
    updateJunkSelectedSummary();
    const quickJunkEl = document.getElementById('quick-junk-estimate');
    if (quickJunkEl) quickJunkEl.textContent = data.total_formatted || formatBytes(data.total_bytes || 0);
    showToast(`Quét hoàn tất: Phát hiện ${data.total_formatted} file rác!`, 'success');

  } catch (err) {
    showToast(`Lỗi quét file rác: ${err.message}`, 'danger');
    listContainer.innerHTML = `<div class="card" style="color: var(--danger); text-align: center;">Lỗi phân tích rác: ${err.message}</div>`;
  } finally {
    btnScan.disabled = false;
    btnScan.innerHTML = `<svg style="width:18px;height:18px;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg> Quét Lại Rác`;
  }
}

function renderJunkList() {
  const container = document.getElementById('junk-categories-list');
  if (!state.junkCategories || state.junkCategories.length === 0) {
    container.innerHTML = `<div class="card" style="text-align:center;">Không tìm thấy tệp rác nào. Máy tính của bạn rất sạch!</div>`;
    return;
  }

  container.innerHTML = state.junkCategories.map(cat => {
    const isChecked = state.selectedJunkCategories.has(cat.id);
    const hasFiles = cat.total_files > 0;
    
    let safetyBadge = '';
    if (cat.safety === 'high') {
      safetyBadge = '<span class="badge" style="background:rgba(16,185,129,0.15);color:var(--success);font-size:0.75rem;">An toàn tuyệt đối</span>';
    } else {
      safetyBadge = '<span class="badge" style="background:rgba(59,130,246,0.15);color:var(--secondary);font-size:0.75rem;">An toàn</span>';
    }

    return `
      <div class="junk-item">
        <div class="junk-item-left">
          <input type="checkbox" class="custom-checkbox junk-checkbox" data-id="${cat.id}" ${isChecked ? 'checked' : ''} ${!hasFiles ? 'disabled' : ''}>
          <div class="junk-title-group">
            <div style="display: flex; align-items: center; gap: 8px;">
              <h4>${cat.name}</h4>
              ${safetyBadge}
            </div>
            <p>${cat.description}</p>
          </div>
        </div>

        <div class="junk-item-right">
          <div>
            <div class="junk-size">${cat.total_formatted}</div>
            <div class="junk-files-count">${cat.total_files.toLocaleString()} tệp</div>
          </div>
        </div>
      </div>
    `;
  }).join('');

  // Attach change listeners
  document.querySelectorAll('.junk-checkbox').forEach(chk => {
    chk.addEventListener('change', (e) => {
      const id = e.target.getAttribute('data-id');
      if (e.target.checked) {
        state.selectedJunkCategories.add(id);
      } else {
        state.selectedJunkCategories.delete(id);
      }
      updateJunkSelectedSummary();
    });
  });
}

function updateJunkSelectedSummary() {
  let totalBytes = 0;
  state.junkCategories.forEach(cat => {
    if (state.selectedJunkCategories.has(cat.id)) {
      totalBytes += cat.total_bytes;
    }
  });

  const sizeLabel = document.getElementById('selected-junk-size');
  const btnClean = document.getElementById('btn-clean-selected-junk');

  sizeLabel.textContent = formatBytes(totalBytes);
  btnClean.disabled = (state.selectedJunkCategories.size === 0 || totalBytes === 0);
}

// -----------------------------------------------------------------------------
// Duplicate Files Finder
// -----------------------------------------------------------------------------
async function startDuplicateScan() {
  const targetDir = document.getElementById('dup-target-dir').value.trim();
  const minSizeMb = document.getElementById('dup-min-size').value;
  const fileType = document.getElementById('dup-file-type').value;

  if (!targetDir) {
    showToast("Vui lòng nhập đường dẫn thư mục hoặc ổ đĩa cần quét!", "warning");
    return;
  }

  let fileExts = null;
  if (fileType === 'images') fileExts = ['jpg', 'jpeg', 'png', 'webp', 'gif', 'bmp', 'svg', 'raw', 'cr2', 'nef'];
  else if (fileType === 'videos') fileExts = ['mp4', 'mkv', 'mov', 'avi', 'wmv', 'flv', 'webm'];
  else if (fileType === 'docs') fileExts = ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt'];
  else if (fileType === 'archives') fileExts = ['zip', 'rar', '7z', 'tar', 'gz', 'iso'];

  const btnStart = document.getElementById('btn-start-duplicate-scan');
  const btnCancel = document.getElementById('btn-cancel-duplicate-scan');
  const progressCard = document.getElementById('dup-progress-card');
  const resultsBar = document.getElementById('dup-results-bar');
  const targets = targetDir.split(/[,;]+/).map(s => s.trim()).filter(Boolean);
  if (targets.length === 0) {
    showToast("Vui lòng nhập đường dẫn thư mục hoặc ổ đĩa hợp lệ!", "warning");
    return;
  }

  const container = document.getElementById('duplicate-groups-container');

  btnStart.style.display = 'none';
  btnCancel.style.display = 'inline-flex';
  progressCard.style.display = 'block';
  resultsBar.style.display = 'none';
  container.innerHTML = '';

  state.isScanningDuplicates = true;

  try {
    const res = await fetch('/api/duplicates/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        targets: targets,
        min_size_mb: parseFloat(minSizeMb),
        file_types: fileExts
      })
    });
    const data = await res.json();
    if (!data.started) {
      throw new Error("Không thể khởi động tác vụ quét");
    }

    // Start polling status
    pollDuplicateProgress();

  } catch (err) {
    showToast(`Lỗi quét tệp trùng: ${err.message}`, 'danger');
    btnStart.style.display = 'inline-flex';
    btnCancel.style.display = 'none';
    progressCard.style.display = 'none';
    state.isScanningDuplicates = false;
  }
}

let isLoadingDuplicateResults = false;

function pollDuplicateProgress() {
  if (state.duplicatePollTimer) {
    clearTimeout(state.duplicatePollTimer);
    state.duplicatePollTimer = null;
  }

  let isHandled = false;

  const checkStatus = async () => {
    if (!state.isScanningDuplicates || isHandled) return;

    try {
      const res = await fetch('/api/duplicates/status');
      if (!res.ok) throw new Error("Status check failed");
      const data = await res.json();
      const p = data.progress;

      const phaseEl = document.getElementById('dup-progress-phase');
      if (phaseEl) phaseEl.textContent = p.phase || 'Đang quét...';
      const pctEl = document.getElementById('dup-progress-pct');
      if (pctEl) pctEl.textContent = `${p.percent}%`;
      const barEl = document.getElementById('dup-progress-bar');
      if (barEl) barEl.style.width = `${p.percent}%`;
      const fileEl = document.getElementById('dup-progress-file');
      if (fileEl) fileEl.textContent = p.current_file || '';
      const statsEl = document.getElementById('dup-progress-stats');
      if (statsEl) statsEl.textContent = `${p.scanned_files.toLocaleString()} tệp đã duyệt`;

      if (data.status === 'completed' || data.status === 'cancelled' || data.status === 'error') {
        isHandled = true;
        state.isScanningDuplicates = false;
        if (state.duplicatePollTimer) {
          clearTimeout(state.duplicatePollTimer);
          state.duplicatePollTimer = null;
        }

        const btnStart = document.getElementById('btn-start-duplicate-scan');
        const btnCancel = document.getElementById('btn-cancel-duplicate-scan');
        const progressCard = document.getElementById('dup-progress-card');
        if (btnStart) btnStart.style.display = 'inline-flex';
        if (btnCancel) btnCancel.style.display = 'none';
        if (progressCard) progressCard.style.display = 'none';

        if (data.status === 'completed') {
          await loadDuplicateResults(false);
        } else if (data.status === 'cancelled') {
          showToast("Đã hủy quá trình quét trùng lặp.", "info");
        } else if (data.status === 'error') {
          showToast(`Quét gặp lỗi: ${data.error_message}`, "danger");
        }
        return;
      }
    } catch (e) {
      console.warn("Poll duplicate status error:", e);
    }

    if (state.isScanningDuplicates && !isHandled) {
      state.duplicatePollTimer = setTimeout(checkStatus, 700);
    }
  };

  state.duplicatePollTimer = setTimeout(checkStatus, 300);
}

async function cancelDuplicateScan() {
  try {
    await fetch('/api/duplicates/cancel', { method: 'POST' });
    showToast("Đang dừng quét...", "info");
  } catch (e) {
    console.error(e);
  }
}

async function loadDuplicateResults(silent = false) {
  if (isLoadingDuplicateResults) return;
  isLoadingDuplicateResults = true;

  try {
    const res = await fetch('/api/duplicates/results');
    const data = await res.json();
    state.duplicateResults = data.groups || [];

    // Pre-populate selected paths
    state.selectedDuplicatePaths.clear();
    state.duplicateResults.forEach(grp => {
      grp.files.forEach(f => {
        if (f.selected) {
          state.selectedDuplicatePaths.add(f.path);
        }
      });
    });

    renderDuplicateResults();
    updateDuplicateSelectedSummary();

    if (!silent) {
      const totalWasted = state.duplicateResults.reduce((acc, g) => acc + g.wasted_bytes, 0);
      showToast(`Tìm thấy ${state.duplicateResults.length} nhóm tệp trùng, lãng phí ${formatBytes(totalWasted)}!`, 'success');
    }

  } catch (err) {
    showToast(`Lỗi nạp kết quả trùng: ${err.message}`, 'danger');
  } finally {
    isLoadingDuplicateResults = false;
  }
}

function renderDuplicateResults() {
  const container = document.getElementById('duplicate-groups-container');
  const resultsBar = document.getElementById('dup-results-bar');

  if (!state.duplicateResults || state.duplicateResults.length === 0) {
    resultsBar.style.display = 'none';
    container.innerHTML = `
      <div class="card" style="text-align: center; padding: 40px;">
        <div style="font-size: 1.2rem; font-weight: 700; color: var(--success); margin-bottom: 8px;">Không phát hiện tệp trùng lặp nào!</div>
        <div style="color: var(--text-muted); font-size: 0.9rem;">Thư mục được quét hoàn toàn không có tệp thừa.</div>
      </div>
    `;
    return;
  }

  resultsBar.style.display = 'flex';

  container.innerHTML = state.duplicateResults.map((grp, gIdx) => {
    return `
      <div class="duplicate-group-card" id="dup-card-${grp.id}">
        <div class="duplicate-group-header">
          <div class="duplicate-group-title">
            <span class="dup-badge">Nhóm ${gIdx + 1}</span>
            <span style="font-weight: 700; color: var(--text-main);">${grp.size_formatted} / tệp</span>
            <span style="font-size: 0.82rem; color: var(--text-muted);">(${grp.total_copies} bản sao)</span>
          </div>
          <div style="font-weight: 700; color: var(--warning); font-size: 0.9rem;">
            Lãng phí: ${grp.wasted_formatted}
          </div>
        </div>

        <div class="duplicate-files-list">
          ${grp.files.map(f => {
            const isChecked = state.selectedDuplicatePaths.has(f.path);
            return `
              <div class="duplicate-file-row">
                <div class="dup-file-info">
                  <input type="checkbox" class="custom-checkbox dup-file-checkbox" data-path="${escapeHtml(f.path)}" ${isChecked ? 'checked' : ''}>
                  <div style="overflow: hidden;">
                    <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 3px;">
                      <span style="font-weight: 600; font-size: 0.92rem; color: var(--text-main);">${escapeHtml(f.name)}</span>
                      ${f.is_oldest ? '<span class="dup-original-badge">Bản gốc (Cũ nhất)</span>' : ''}
                    </div>
                    <div class="dup-file-path" title="${escapeHtml(f.path)}">
                      ${escapeHtml(f.directory)}
                    </div>
                  </div>
                </div>

                <div style="display: flex; align-items: center; gap: 16px;">
                  <span style="font-size: 0.78rem; color: var(--text-dim);">${f.mtime_str}</span>
                  <button class="btn btn-sm btn-outline btn-open-explorer" data-path="${escapeHtml(f.path)}" title="Mở thư mục trong Windows Explorer">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 19a2 2 0 01-2 2H4a2 2 0 01-2-2V5a2 2 0 012-2h5l2 3h9a2 2 0 012 2z"/></svg>
                    Mở
                  </button>
                </div>
              </div>
            `;
          }).join('')}
        </div>
      </div>
    `;
  }).join('');

  // Event Listeners for checkboxes and open explorer buttons
  document.querySelectorAll('.dup-file-checkbox').forEach(chk => {
    chk.addEventListener('change', (e) => {
      const p = e.target.getAttribute('data-path');
      if (e.target.checked) {
        state.selectedDuplicatePaths.add(p);
      } else {
        state.selectedDuplicatePaths.delete(p);
      }
      updateDuplicateSelectedSummary();
    });
  });

  document.querySelectorAll('.btn-open-explorer').forEach(btn => {
    btn.addEventListener('click', () => {
      const p = btn.getAttribute('data-path');
      openInExplorer(p);
    });
  });
}

function updateDuplicateSelectedSummary() {
  let freedBytes = 0;
  // Calculate total bytes of selected files
  state.duplicateResults.forEach(grp => {
    grp.files.forEach(f => {
      if (state.selectedDuplicatePaths.has(f.path)) {
        freedBytes += f.size;
      }
    });
  });

  document.getElementById('dup-selected-freed').textContent = formatBytes(freedBytes);
  document.getElementById('btn-delete-duplicates').disabled = (state.selectedDuplicatePaths.size === 0);
}

// -----------------------------------------------------------------------------
// Large Files Scanner
// -----------------------------------------------------------------------------
async function scanLargeFiles() {
  const targetDir = document.getElementById('large-target-dir').value.trim();
  const minSizeMb = document.getElementById('large-min-size').value;
  const limit = document.getElementById('large-limit').value;

  if (!targetDir) {
    showToast("Vui lòng nhập thư mục cần quét tệp lớn!", "warning");
    return;
  }

  const container = document.getElementById('large-files-container');
  const btnScan = document.getElementById('btn-scan-large-files');
  btnScan.disabled = true;
  btnScan.innerHTML = `<span class="pulse-dot"></span> Đang quét...`;

  container.innerHTML = `
    <div style="text-align: center; padding: 40px; color: var(--text-muted);">
      <div class="pulse-dot" style="margin: 0 auto 16px auto; width: 14px; height: 14px;"></div>
      Đang tìm kiếm các tệp lớn hơn ${minSizeMb} MB...
    </div>
  `;

  try {
    const res = await fetch('/api/large_files/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        target_dir: targetDir,
        min_size_mb: parseFloat(minSizeMb),
        limit: parseInt(limit)
      })
    });
    const data = await res.json();
    if (data.error) throw new Error(data.error);
    state.largeFiles = data.files || [];

    renderLargeFilesTable(data);
    showToast(`Tìm thấy ${state.largeFiles.length} tệp lớn (Tổng ${data.total_formatted || '0 B'})!`, 'success');

  } catch (err) {
    showToast(`Lỗi quét tệp lớn: ${err.message}`, 'danger');
    container.innerHTML = `<div style="text-align:center; padding: 30px; color: var(--danger);">Lỗi: ${err.message}</div>`;
  } finally {
    btnScan.disabled = false;
    btnScan.innerHTML = `<svg style="width:18px;height:18px;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg> Quét Tệp Lớn`;
  }
}

function renderLargeFilesTable(data) {
  const container = document.getElementById('large-files-container');
  const files = data.files || [];

  if (files.length === 0) {
    container.innerHTML = `
      <div style="text-align: center; padding: 32px 20px; color: var(--text-muted);">
        Không tìm thấy tệp nào vượt quá kích thước yêu cầu.
      </div>
    `;
    return;
  }

  const maxFileSize = files[0].size || 1;
  const totalBytes = files.reduce((sum, f) => sum + (f.size || 0), 0);

  container.innerHTML = `
    <div class="large-files-summary">
      <span>Hiển thị <strong>${files.length}</strong> tệp lớn nhất</span>
      <span>Tổng dung lượng: <strong>${formatBytes(totalBytes)}</strong></span>
    </div>
    <div class="data-table-container large-files-table-wrap">
      <table class="data-table large-files-table">
        <thead>
          <tr>
            <th class="col-file">Tệp & Đường dẫn</th>
            <th class="col-size">Dung lượng</th>
            <th class="col-date">Sửa đổi</th>
            <th class="col-actions">Thao tác</th>
          </tr>
        </thead>
        <tbody>
          ${files.map(f => {
            const pct = Math.max(4, Math.round((f.size / maxFileSize) * 100));
            const [datePart, timePart] = (f.mtime_str || '').split(' ');
            return `
              <tr>
                <td class="col-file">
                  <div class="file-name-cell">
                    <div class="file-icon">${escapeHtml((f.extension || 'FILE').toUpperCase().slice(0, 4))}</div>
                    <div class="file-meta-cell">
                      <div class="file-name-text" title="${escapeHtml(f.name)}">${escapeHtml(f.name)}</div>
                      <div class="file-dir-text" title="${escapeHtml(f.path)}">${escapeHtml(f.directory)}</div>
                    </div>
                  </div>
                </td>
                <td class="col-size">
                  <div class="file-size-stack">
                    <span class="file-size-value">${f.size_formatted}</span>
                    <div class="progress-container" style="height: 5px; margin-bottom: 0;">
                      <div class="progress-bar" style="width: ${pct}%;"></div>
                    </div>
                  </div>
                </td>
                <td class="col-date">
                  <div class="file-date-stack">
                    <span>${escapeHtml(datePart || '')}</span>
                    <span class="file-date-time">${escapeHtml(timePart || '')}</span>
                  </div>
                </td>
                <td class="col-actions">
                  <div class="file-actions-group">
                    <button class="btn btn-sm btn-outline btn-icon-sm btn-open-explorer" data-path="${escapeHtml(f.path)}" title="Mở thư mục trong Explorer">
                      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 19a2 2 0 01-2 2H4a2 2 0 01-2-2V5a2 2 0 012-2h5l2 3h9a2 2 0 012 2z"/></svg>
                    </button>
                    <button class="btn btn-sm btn-danger btn-icon-sm btn-delete-single-file" data-path="${escapeHtml(f.path)}" data-size="${f.size_formatted}" data-name="${escapeHtml(f.name)}" title="Xóa tệp này">
                      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M19 6v14a2 2 0 01-2 2H7a2 2 0 01-2-2V6m3 0V4a2 2 0 012-2h4a2 2 0 012 2v2"/></svg>
                    </button>
                  </div>
                </td>
              </tr>
            `;
          }).join('')}
        </tbody>
      </table>
    </div>
  `;

  // Attach handlers
  container.querySelectorAll('.btn-open-explorer').forEach(btn => {
    btn.addEventListener('click', () => {
      openInExplorer(btn.getAttribute('data-path'));
    });
  });

  container.querySelectorAll('.btn-delete-single-file').forEach(btn => {
    btn.addEventListener('click', () => {
      const p = btn.getAttribute('data-path');
      const sz = btn.getAttribute('data-size');
      const nm = btn.getAttribute('data-name');
      confirmDeleteAction({
        title: "Xác Nhận Xóa Tệp Lớn",
        message: `Bạn có chắc muốn xóa tệp: <strong>${escapeHtml(nm)}</strong> (${escapeHtml(sz)})?<br><span style="font-size:0.8rem;color:var(--text-dim);word-break:break-all;">${escapeHtml(p)}</span>`,
        paths: [p],
        defaultRecycleBin: true,
        onSuccess: (d) => {
          const deletedSet = new Set(d?.deleted_paths || [p]);
          state.largeFiles = state.largeFiles.filter(item => !deletedSet.has(item.path));
          renderLargeFilesTable({ files: state.largeFiles });
          loadSystemOverview();
        }
      });
    });
  });
}

// -----------------------------------------------------------------------------
// Drive Optimization & TRIM
// -----------------------------------------------------------------------------
async function runDriveTrim(driveLetter) {
  const terminal = document.getElementById('trim-terminal');
  terminal.textContent = `[${new Date().toLocaleTimeString()}] Đang gửi lệnh TRIM tới ổ đĩa ${driveLetter}:\\...\nVui lòng chờ trong giây lát...\n`;

  try {
    const res = await fetch('/api/optimize/trim', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ drive: driveLetter })
    });
    const data = await res.json();

    terminal.textContent += `\n` + (data.output || data.message || "Hoàn tất.");

    if (data.success) {
      showToast(data.message, 'success');
    } else {
      if (data.need_admin) {
        showToast("Cần quyền Administrator để thực thi lệnh TRIM!", 'warning');
        terminal.textContent += `\n\n[Gợi ý] Hãy nhấn nút 'Nâng quyền Admin' ở góc trên bên phải để khởi động lại ứng dụng với quyền Quản trị viên.`;
      } else {
        showToast(data.message, 'danger');
      }
    }
  } catch (err) {
    terminal.textContent += `\n[Lỗi kết nối]: ${err.message}`;
    showToast(`Lỗi TRIM: ${err.message}`, 'danger');
  }
}

// -----------------------------------------------------------------------------
// Modal & Deletion Actions
// -----------------------------------------------------------------------------
let pendingAction = null;

function confirmDeleteAction({ title, message, paths, defaultRecycleBin = true, onConfirm, onSuccess }) {
  const modal = document.getElementById('confirm-modal');
  document.getElementById('modal-title').textContent = title || "Xác Nhận Dọn Dẹp";
  document.getElementById('modal-body-text').innerHTML = message;
  const chkRecycle = document.getElementById('modal-use-recycle-bin');
  if (chkRecycle) chkRecycle.checked = defaultRecycleBin !== false;
  
  pendingAction = async () => {
    const useRecycleBin = document.getElementById('modal-use-recycle-bin').checked;
    if (onConfirm) {
      await onConfirm(useRecycleBin);
    } else if (paths && paths.length > 0) {
      try {
        const res = await fetch('/api/duplicates/delete', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ paths, use_recycle_bin: useRecycleBin })
        });
        const d = await res.json();
        showToast(`Đã dọn dẹp thành công ${d.deleted_count} tệp, giải phóng ${d.freed_formatted}!`, 'success');
        if (onSuccess) onSuccess(d);
      } catch (err) {
        showToast(`Lỗi khi xóa tệp: ${err.message}`, 'danger');
      }
    }
  };

  modal.classList.add('active');
}

function closeModal() {
  document.getElementById('confirm-modal').classList.remove('active');
  pendingAction = null;
}

// -----------------------------------------------------------------------------
// Global Event Listeners
// -----------------------------------------------------------------------------
function setupEventListeners() {
  // Modal buttons
  const btnModalClose = document.getElementById('modal-btn-close');
  const btnModalCancel = document.getElementById('modal-btn-cancel');
  const btnModalConfirm = document.getElementById('modal-btn-confirm');
  let isModalBusy = false;

  btnModalClose.addEventListener('click', () => { if (!isModalBusy) closeModal(); });
  btnModalCancel.addEventListener('click', () => { if (!isModalBusy) closeModal(); });
  btnModalConfirm.addEventListener('click', async () => {
    if (isModalBusy) return;
    if (!pendingAction) {
      closeModal();
      return;
    }
    isModalBusy = true;
    const origHtml = btnModalConfirm.innerHTML;
    btnModalConfirm.disabled = true;
    btnModalCancel.disabled = true;
    btnModalClose.disabled = true;
    btnModalConfirm.innerHTML = `<span class="pulse-dot"></span> Đang dọn dẹp...`;
    try {
      await pendingAction();
    } finally {
      isModalBusy = false;
      btnModalConfirm.disabled = false;
      btnModalCancel.disabled = false;
      btnModalClose.disabled = false;
      btnModalConfirm.innerHTML = origHtml;
      closeModal();
    }
  });

  // Junk Buttons
  document.getElementById('btn-scan-junk').addEventListener('click', scanJunkCategories);

  // Performance & Cooling Tuning Buttons
  const btnTuningRefresh = document.getElementById('btn-tuning-refresh');
  if (btnTuningRefresh) btnTuningRefresh.addEventListener('click', () => loadTuningStatus(true, state.aiAnalysis ? state.aiProfile : null));
  const btnTuningAiScan = document.getElementById('btn-tuning-ai-scan');
  if (btnTuningAiScan) btnTuningAiScan.addEventListener('click', () => runAiSmartScan(false, state.aiAnalysis ? state.aiProfile : null));
  document.querySelectorAll('.ai-profile-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      if (state.isAiBusy || state.isTuningBusy) return;
      const profile = btn.getAttribute('data-profile');
      if (!profile) return;
      syncAiProfileButtons(profile);
      runAiSmartScan(false, state.aiProfile);
    });
  });
  const btnPingDns = document.getElementById('btn-ping-dns');
  if (btnPingDns) btnPingDns.addEventListener('click', runDnsPingBenchmark);
  const btnCheckUpdate = document.getElementById('btn-check-update');
  if (btnCheckUpdate) btnCheckUpdate.addEventListener('click', () => checkAppUpdate(true));
  const btnApplyUpdate = document.getElementById('btn-apply-update');
  if (btnApplyUpdate) btnApplyUpdate.addEventListener('click', applyAppUpdate);
  const btnDismissUpdate = document.getElementById('btn-dismiss-update');
  if (btnDismissUpdate) {
    btnDismissUpdate.addEventListener('click', () => {
      const b = document.getElementById('app-update-banner');
      if (b) b.style.display = 'none';
    });
  }
  setTimeout(() => checkAppUpdate(false), 3500);
  const toggleAutoMux = document.getElementById('toggle-ai-automux');
  if (toggleAutoMux) {
    toggleAutoMux.addEventListener('change', async () => {
      try {
        const res = await fetch('/api/tuning/auto_mux', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ enabled: toggleAutoMux.checked }),
        });
        const d = await res.json();
        const stEl = document.getElementById('ai-automux-status');
        if (stEl) {
          const ts = d.last_switch_str ? ` (${d.last_switch_str})` : '';
          stEl.textContent = `🤖 Auto-MUX AI: ${d.last_action_msg || ''}${ts}`;
        }
        showToast(toggleAutoMux.checked ? 'Đã bật tự động tối ưu khi chuyển card.' : 'Đã tắt tự động tối ưu khi chuyển card.', 'info');
      } catch (e) {
        showToast(`Lỗi lưu cấu hình Auto-MUX: ${e.message}`, 'error');
      }
    });
  }
  document.querySelectorAll('.dns-preset-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const preset = btn.getAttribute('data-dns-preset');
      if (preset) applyDnsPreset(preset);
    });
  });
  const btnAiApplySelected = document.getElementById('btn-ai-apply-selected');
  if (btnAiApplySelected) btnAiApplySelected.addEventListener('click', applyAiSmartRecommendations);
  const btnAiSelectAll = document.getElementById('btn-ai-select-all');
  if (btnAiSelectAll) {
    btnAiSelectAll.addEventListener('click', () => {
      (state.aiAnalysis?.findings || []).forEach(f => {
        if (!isAdvisoryFinding(f)) state.selectedAiFindingIds.add(f.id);
      });
      renderAiDiagnostic(state.aiAnalysis);
    });
  }
  const btnAiDeselectAll = document.getElementById('btn-ai-deselect-all');
  if (btnAiDeselectAll) {
    btnAiDeselectAll.addEventListener('click', () => {
      state.selectedAiFindingIds.clear();
      renderAiDiagnostic(state.aiAnalysis);
    });
  }
  const btnTuningOptAll = document.getElementById('btn-tuning-optimize-all');
  if (btnTuningOptAll) btnTuningOptAll.addEventListener('click', runOptimizeAllTuning);
  const btnTuningRestore = document.getElementById('btn-tuning-restore');
  if (btnTuningRestore) btnTuningRestore.addEventListener('click', runRestoreTuningDefaults);
  const btnTuningElevate = document.getElementById('btn-tuning-elevate');
  if (btnTuningElevate) {
    btnTuningElevate.addEventListener('click', async () => {
      try {
        await fetch('/api/system/restart_admin', { method: 'POST' });
        showToast('Đang khởi động lại CleanPC với quyền Administrator...', 'info');
      } catch (e) {
        showToast(`Lỗi nâng quyền: ${e.message}`, 'danger');
      }
    });
  }
  document.getElementById('btn-select-all-junk').addEventListener('click', () => {
    state.junkCategories.forEach(c => {
      if (c.total_files > 0) state.selectedJunkCategories.add(c.id);
    });
    renderJunkList();
    updateJunkSelectedSummary();
  });
  document.getElementById('btn-deselect-all-junk').addEventListener('click', () => {
    state.selectedJunkCategories.clear();
    renderJunkList();
    updateJunkSelectedSummary();
  });

  document.getElementById('btn-clean-selected-junk').addEventListener('click', () => {
    const selectedIds = Array.from(state.selectedJunkCategories);
    let totalSize = 0;
    state.junkCategories.forEach(c => {
      if (state.selectedJunkCategories.has(c.id)) totalSize += c.total_bytes;
    });

    confirmDeleteAction({
      title: "Xác Nhận Dọn Rác Hệ Thống",
      message: `Bạn sắp dọn dẹp <strong>${selectedIds.length} danh mục rác</strong> đã chọn, ước tính giải phóng <strong>${formatBytes(totalSize)}</strong> dung lượng.`,
      defaultRecycleBin: false,
      onConfirm: async (useRecycleBin) => {
        try {
          const res = await fetch('/api/junk/clean', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ category_ids: selectedIds, use_recycle_bin: useRecycleBin })
          });
          const d = await res.json();
          showToast(`Đã dọn dẹp ${d.total_deleted_files} tệp rác, giải phóng ${d.total_freed_formatted}!`, 'success');
          scanJunkCategories();
          loadSystemOverview();
        } catch (e) {
          showToast(`Lỗi dọn rác: ${e.message}`, 'danger');
        }
      }
    });
  });

  // Duplicate Buttons
  document.getElementById('btn-start-duplicate-scan').addEventListener('click', startDuplicateScan);
  document.getElementById('btn-cancel-duplicate-scan').addEventListener('click', cancelDuplicateScan);

  document.getElementById('btn-dup-keep-oldest').addEventListener('click', () => {
    state.selectedDuplicatePaths.clear();
    state.duplicateResults.forEach(grp => {
      grp.files.forEach(f => {
        if (!f.is_oldest) state.selectedDuplicatePaths.add(f.path);
      });
    });
    renderDuplicateResults();
    updateDuplicateSelectedSummary();
    showToast("Đã chọn giữ lại các bản gốc cũ nhất và tích chọn các bản sao.", 'info');
  });

  document.getElementById('btn-dup-keep-newest').addEventListener('click', () => {
    state.selectedDuplicatePaths.clear();
    state.duplicateResults.forEach(grp => {
      const newest = grp.files.reduce((prev, curr) => (curr.mtime > prev.mtime ? curr : prev), grp.files[0]);
      grp.files.forEach(f => {
        if (f.path !== newest.path) state.selectedDuplicatePaths.add(f.path);
      });
    });
    renderDuplicateResults();
    updateDuplicateSelectedSummary();
    showToast("Đã chọn giữ lại các bản mới nhất và tích chọn các bản cũ hơn.", 'info');
  });

  document.getElementById('btn-dup-deselect').addEventListener('click', () => {
    state.selectedDuplicatePaths.clear();
    renderDuplicateResults();
    updateDuplicateSelectedSummary();
  });

  document.getElementById('btn-delete-duplicates').addEventListener('click', () => {
    const paths = Array.from(state.selectedDuplicatePaths);
    confirmDeleteAction({
      title: "Xác Nhận Xóa Tệp Trùng Lặp",
      message: `Bạn đã chọn xóa <strong>${paths.length} tệp trùng lặp</strong>.<br>Hệ thống sẽ giữ lại bản gốc và loại bỏ các bản sao thừa.`,
      paths: paths,
      onSuccess: () => {
        // Refresh duplicate scan results silently to prevent duplicate toast
        loadDuplicateResults(true);
        loadSystemOverview();
      }
    });
  });

  // Large Files Buttons
  document.getElementById('btn-scan-large-files').addEventListener('click', scanLargeFiles);

  // Quick Clean 1-Click
  const btnQuickClean = document.getElementById('btn-quick-clean');
  btnQuickClean.addEventListener('click', async () => {
    if (btnQuickClean.disabled) return;
    const origHtml = btnQuickClean.innerHTML;
    btnQuickClean.disabled = true;
    btnQuickClean.innerHTML = `<span class="pulse-dot"></span> Đang quét rác an toàn...`;

    try {
      const res = await fetch('/api/junk/scan', { method: 'POST' });
      const data = await res.json();
      if (data.error) {
        throw new Error(data.error);
      }

      state.junkCategories = data.categories || [];
      state.selectedJunkCategories.clear();
      state.junkCategories.forEach(cat => {
        if (cat.default_checked && cat.total_bytes > 0) {
          state.selectedJunkCategories.add(cat.id);
        }
      });

      const quickJunkEl = document.getElementById('quick-junk-estimate');
      if (quickJunkEl) {
        quickJunkEl.textContent = data.total_formatted || formatBytes(data.total_bytes || 0);
      }
      renderJunkList();
      updateJunkSelectedSummary();

      const safeCats = state.junkCategories.filter(c => c.default_checked && c.total_bytes > 0);
      if (safeCats.length === 0) {
        showToast("Máy tính của bạn đang rất sạch! Không có file rác an toàn nào cần dọn.", "success");
        return;
      }

      const safeIds = safeCats.map(c => c.id);
      const safeBytes = safeCats.reduce((sum, c) => sum + (c.total_bytes || 0), 0);
      const safeFiles = safeCats.reduce((sum, c) => sum + (c.total_files || 0), 0);

      confirmDeleteAction({
        title: "Xác Nhận Dọn Dẹp Nhanh 1-Click",
        message: `Đã phát hiện <strong>${safeFiles.toLocaleString()} tệp rác an toàn</strong> thuộc <strong>${safeCats.length} danh mục</strong> (ước tính giải phóng <strong>${formatBytes(safeBytes)}</strong>).<br><br>Bạn có muốn tiến hành dọn dẹp ngay không?`,
        defaultRecycleBin: false,
        onConfirm: async (useRecycleBin) => {
          try {
            const cleanRes = await fetch('/api/junk/clean', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ category_ids: safeIds, use_recycle_bin: useRecycleBin })
            });
            const d = await cleanRes.json();
            if (!d.success && d.error) {
              throw new Error(d.error);
            }
            let msg = `Đã dọn dẹp ${d.total_deleted_files || 0} tệp rác, giải phóng ${d.total_freed_formatted || '0 B'}!`;
            if (d.total_locked_bytes > 0) {
              msg += ` (${d.total_locked_formatted} đang bị ứng dụng khác khóa)`;
            }
            showToast(msg, 'success');
            loadSystemOverview();
            scanJunkCategories();
          } catch (err) {
            showToast(`Lỗi dọn rác nhanh: ${err.message}`, 'danger');
          }
        }
      });
    } catch (err) {
      showToast(`Lỗi quét rác: ${err.message}`, 'danger');
    } finally {
      btnQuickClean.disabled = false;
      btnQuickClean.innerHTML = origHtml;
    }
  });

  // Empty Recycle Bin
  document.getElementById('btn-empty-recycle').addEventListener('click', () => {
    confirmDeleteAction({
      title: "Dọn Sạch Thùng Rác (Recycle Bin)",
      message: `Bạn có chắc muốn làm trống Thùng rác của toàn bộ các ổ đĩa? Hành động này sẽ giải phóng vĩnh viễn không gian đã xóa.`,
      onConfirm: async () => {
        try {
          const res = await fetch('/api/recycle_bin/empty', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({})
          });
          const d = await res.json();
          if (d.success) {
            showToast("Đã dọn sạch Thùng rác thành công!", "success");
            loadSystemOverview();
          }
        } catch (e) {
          showToast(`Lỗi dọn thùng rác: ${e.message}`, "danger");
        }
      }
    });
  });

  // TRIM Buttons
  document.querySelectorAll('.btn-run-trim').forEach(btn => {
    btn.addEventListener('click', () => {
      const drive = btn.getAttribute('data-drive');
      runDriveTrim(drive);
    });
  });

  // Restart Admin Button
  document.getElementById('btn-restart-admin').addEventListener('click', async () => {
    try {
      const res = await fetch('/api/system/restart_admin', { method: 'POST' });
      const d = await res.json();
      if (d.success) {
        showToast("Đang kích hoạt hộp thoại UAC để chạy với quyền Admin...", 'info');
      }
    } catch (e) {
      showToast(`Lỗi nâng quyền: ${e.message}`, 'danger');
    }
  });

  // Exit App Button
  const btnExitApp = document.getElementById('btn-exit-app');
  if (btnExitApp) {
    btnExitApp.addEventListener('click', async () => {
      if (confirm("Bạn có chắc chắn muốn thoát hoàn toàn CleanPC Master?")) {
        try {
          if (window.pywebview && window.pywebview.api && window.pywebview.api.exit_app) {
            await window.pywebview.api.exit_app();
          } else {
            await fetch('/api/app/exit', { method: 'POST' });
          }
          document.body.innerHTML = `
            <div style="height: 100vh; display: flex; align-items: center; justify-content: center; text-align: center; font-family: sans-serif; background: #070a13; color: #fff;">
              <div>
                <h2 style="color: #00e5ff; margin-bottom: 12px;">CleanPC Master đã dừng an toàn.</h2>
                <p style="color: #94a3b8;">Hẹn gặp lại bạn lần sau!</p>
              </div>
            </div>
          `;
        } catch (e) {
          window.close();
        }
      }
    });
  }
  // Memory Clean Buttons
  const btnManualCleanRam = document.getElementById('btn-manual-clean-ram');
  if (btnManualCleanRam) {
    btnManualCleanRam.addEventListener('click', cleanMemory);
  }

  const chkAutostartWindows = document.getElementById('chk-autostart-windows');
  if (chkAutostartWindows) {
    chkAutostartWindows.addEventListener('change', updateAutostartConfig);
  }

  const chkAutoCleanRam = document.getElementById('chk-auto-clean-ram');
  if (chkAutoCleanRam) {
    chkAutoCleanRam.addEventListener('change', updateMemoryDaemonConfig);
  }

  const rangeCleanThreshold = document.getElementById('range-clean-threshold');
  const lblThresholdVal = document.getElementById('lbl-threshold-val');
  if (rangeCleanThreshold) {
    rangeCleanThreshold.addEventListener('input', () => {
      if (lblThresholdVal) lblThresholdVal.textContent = `${rangeCleanThreshold.value}%`;
    });
    rangeCleanThreshold.addEventListener('change', updateMemoryDaemonConfig);
  }

  const chkGameGuard = document.getElementById('chk-game-guard');
  if (chkGameGuard) {
    chkGameGuard.addEventListener('change', updateMemoryDaemonConfig);
  }

  const chkOptStandby = document.getElementById('chk-opt-standby');
  if (chkOptStandby) {
    chkOptStandby.addEventListener('change', updateMemoryDaemonConfig);
  }

  const chkOptWorkingsets = document.getElementById('chk-opt-workingsets');
  if (chkOptWorkingsets) {
    chkOptWorkingsets.addEventListener('change', updateMemoryDaemonConfig);
  }

  const chkOptProtectForeground = document.getElementById('chk-opt-protect-foreground');
  if (chkOptProtectForeground) {
    chkOptProtectForeground.addEventListener('change', updateMemoryDaemonConfig);
  }

  // SMART Disk Refresh
  const btnRefreshSmart = document.getElementById('btn-refresh-smart');
  if (btnRefreshSmart) {
    btnRefreshSmart.addEventListener('click', () => loadDisksSmart(true));
  }
}

// -----------------------------------------------------------------------------
// Real-Time Memory Management & Mem Reduct
// -----------------------------------------------------------------------------
async function loadMemoryStatus() {
  try {
    const res = await fetch('/api/memory/status');
    if (!res.ok) return;
    const data = await res.json();
    state.memoryStatus = data;

    const pct = data.used_percent;
    const pctDisp = document.getElementById('ram-percent-display');
    const circleBar = document.getElementById('ram-circle-bar');
    if (pctDisp) pctDisp.textContent = `${pct}%`;
    if (circleBar) {
      const circ = 565.48;
      circleBar.style.strokeDashoffset = circ - (circ * (pct / 100));
    }

    const summaryText = document.getElementById('ram-summary-text');
    if (summaryText) {
      summaryText.textContent = `${data.used_formatted} / ${data.total_formatted} (Trống: ${data.available_formatted})`;
    }

    const inUse = document.getElementById('ram-stat-in-use');
    if (inUse) inUse.textContent = data.used_formatted;

    const standby = document.getElementById('ram-stat-standby');
    if (standby) standby.textContent = data.system_cache_formatted;

    const free = document.getElementById('ram-stat-free');
    if (free) free.textContent = data.available_formatted;

    const pagefile = document.getElementById('ram-stat-pagefile');
    if (pagefile) pagefile.textContent = data.pagefile_used_formatted;

    const pagefileSub = document.getElementById('ram-stat-pagefile-sub');
    if (pagefileSub) pagefileSub.textContent = `Đã dùng ${data.pagefile_percent}% bộ nhớ ảo (${data.pagefile_total_formatted})`;

    const adminInd = document.getElementById('ram-admin-indicator');
    if (adminInd) {
      let gamingText = data.is_gaming ? ' • <span style="color:var(--warning);font-weight:700;">🎮 Đang trong Game Fullscreen (Gaming Guard)</span>' : '';
      let adminText = data.is_admin ? '<span style="color:var(--success);">Administrator (NT Purge Ready)</span>' : '<span style="color:var(--text-muted);">Standard User</span>';
      adminInd.innerHTML = `${adminText}${gamingText}`;
    }
  } catch (e) {
    console.warn('[loadMemoryStatus error]:', e);
  }
}

async function cleanMemory() {
  const btn = document.getElementById('btn-manual-clean-ram');
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = `<span class="pulse-dot"></span> Đang giải phóng RAM...`;
  }

  const purgeStandby = document.getElementById('chk-opt-standby')?.checked ?? true;
  const emptyWorkingSets = document.getElementById('chk-opt-workingsets')?.checked ?? true;
  const skipForeground = document.getElementById('chk-opt-protect-foreground')?.checked ?? true;

  try {
    const res = await fetch('/api/memory/clean', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        purge_standby: purgeStandby,
        empty_working_sets: emptyWorkingSets,
        flush_modified: true,
        skip_foreground: skipForeground
      })
    });
    const d = await res.json();
    if (d.success) {
      showToast(`Thu hồi thành công ${d.freed_formatted} RAM! (Đã dọn ${d.processes_trimmed} tiến trình nhàn rỗi)`, 'success');
      await loadMemoryStatus();
      await loadMemoryDaemonConfig();
    } else {
      showToast(`Không thể giải phóng RAM: ${d.error || 'Lỗi không xác định'}`, 'danger');
    }
  } catch (e) {
    showToast(`Lỗi dọn RAM: ${e.message}`, 'danger');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/></svg> ⚡ Dọn Dẹp RAM Ngay`;
    }
  }
}

async function loadMemoryDaemonConfig() {
  try {
    const res = await fetch('/api/memory/daemon_config');
    if (!res.ok) return;
    const d = await res.json();

    const chkAuto = document.getElementById('chk-auto-clean-ram');
    if (chkAuto && d.enabled !== undefined) chkAuto.checked = !!d.enabled;

    const rangeThresh = document.getElementById('range-clean-threshold');
    const lblThresh = document.getElementById('lbl-threshold-val');
    if (rangeThresh && d.threshold_pct !== undefined) rangeThresh.value = d.threshold_pct;
    if (lblThresh && d.threshold_pct !== undefined) lblThresh.textContent = `${d.threshold_pct}%`;

    const chkGame = document.getElementById('chk-game-guard');
    if (chkGame && d.pause_in_game !== undefined) chkGame.checked = !!d.pause_in_game;

    const chkStandby = document.getElementById('chk-opt-standby');
    if (chkStandby && d.purge_standby !== undefined) chkStandby.checked = !!d.purge_standby;

    const chkWorkingsets = document.getElementById('chk-opt-workingsets');
    if (chkWorkingsets && d.empty_working_sets !== undefined) chkWorkingsets.checked = !!d.empty_working_sets;

    const chkProtectForeground = document.getElementById('chk-opt-protect-foreground');
    if (chkProtectForeground && d.skip_foreground !== undefined) chkProtectForeground.checked = !!d.skip_foreground;

    const lastTime = document.getElementById('lbl-daemon-last-time');
    if (lastTime && d.last_clean_str) lastTime.textContent = d.last_clean_str;

    const lastFreed = document.getElementById('lbl-daemon-last-freed');
    if (lastFreed && d.last_freed_formatted) lastFreed.textContent = d.last_freed_formatted;

    const cleanCount = document.getElementById('lbl-daemon-clean-count');
    if (cleanCount && d.clean_count !== undefined) cleanCount.textContent = d.clean_count;
  } catch (e) {
    console.warn('[loadMemoryDaemonConfig error]:', e);
  }
}

async function updateMemoryDaemonConfig() {
  try {
    const enabled = document.getElementById('chk-auto-clean-ram')?.checked ?? false;
    const threshold_pct = parseFloat(document.getElementById('range-clean-threshold')?.value ?? 80);
    const pause_in_game = document.getElementById('chk-game-guard')?.checked ?? true;
    const purge_standby = document.getElementById('chk-opt-standby')?.checked ?? true;
    const empty_working_sets = document.getElementById('chk-opt-workingsets')?.checked ?? true;
    const skip_foreground = document.getElementById('chk-opt-protect-foreground')?.checked ?? true;

    const res = await fetch('/api/memory/daemon_config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        enabled,
        threshold_pct,
        cooldown_sec: 180,
        pause_in_game,
        purge_standby,
        empty_working_sets,
        skip_foreground
      })
    });
    const d = await res.json();
    if (d.success) {
      showToast(enabled ? `Đã kích hoạt tự động dọn RAM khi vượt ${threshold_pct}% (Zero-Lag Mode)!` : "Đã cập nhật cấu hình dọn dẹp RAM.", 'info');
      await loadMemoryDaemonConfig();
    }
  } catch (e) {
    showToast(`Lỗi lưu cấu hình: ${e.message}`, 'danger');
  }
}

async function loadAutostartConfig() {
  try {
    const res = await fetch('/api/autostart');
    if (!res.ok) return;
    const d = await res.json();
    const chk = document.getElementById('chk-autostart-windows');
    if (chk && d.enabled !== undefined) chk.checked = !!d.enabled;
  } catch (e) {
    console.warn('[loadAutostartConfig error]:', e);
  }
}

async function updateAutostartConfig() {
  try {
    const chk = document.getElementById('chk-autostart-windows');
    const enabled = chk?.checked ?? false;
    const res = await fetch('/api/autostart', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled })
    });
    const d = await res.json();
    if (d.success) {
      showToast(enabled ? "Đã bật: Ứng dụng sẽ tự khởi động ngầm trong khay hệ thống khi bật Windows!" : "Đã tắt khởi động cùng Windows.", 'info');
      await loadAutostartConfig();
    }
  } catch (e) {
    showToast(`Lỗi cài đặt khởi chạy: ${e.message}`, 'danger');
  }
}

// -----------------------------------------------------------------------------
// S.M.A.R.T Disk Health & Optimization
// -----------------------------------------------------------------------------
async function loadDisksSmart(forceRefresh = false) {
  const container = document.getElementById('smart-disks-container');
  if (!container) return;

  if (state.disksSmart.length === 0 || forceRefresh) {
    container.innerHTML = `
      <div class="card" style="text-align: center; color: var(--text-muted); padding: 40px; grid-column: 1 / -1;">
        <div class="pulse-dot" style="margin: 0 auto 16px auto;"></div>
        Đang phân tích sức khỏe phần cứng S.M.A.R.T và cảm biến nhiệt độ...
      </div>
    `;
  }

  try {
    const url = forceRefresh ? '/api/disks/smart?force=1' : '/api/disks/smart';
    const res = await fetch(url);
    if (!res.ok) throw new Error("Không thể tải thông tin S.M.A.R.T");
    const d = await res.json();
    state.disksSmart = d.disks || [];

    if (state.disksSmart.length === 0) {
      container.innerHTML = `<div class="card" style="text-align:center;grid-column: 1 / -1;">Không phát hiện ổ đĩa vật lý hoặc không đủ quyền truy vấn.</div>`;
      return;
    }

    container.innerHTML = state.disksSmart.map(disk => {
      let tempHtml = '';
      if (disk.temperature !== null && disk.temperature !== undefined) {
        let tempClass = disk.temperature_status === 'danger' ? 'temp-badge-danger' : (disk.temperature_status === 'warning' ? 'temp-badge-warning' : 'temp-badge-good');
        let tempHint = disk.temperature < 55 ? 'Mát mẻ' : (disk.temperature < 70 ? 'Ấm' : 'Quá nhiệt');
        tempHtml = `<span class="${tempClass}">🌡️ ${disk.temperature}°C</span> <span class="smart-metric-hint" style="color:var(--text-dim);">(${tempHint})</span>`;
      } else {
        tempHtml = `<span style="font-size:0.85rem;color:var(--text-dim);">Cần quyền Admin</span>`;
      }

      let lifeHtml = '';
      if (disk.remaining_life_percent !== null && disk.remaining_life_percent !== undefined) {
        lifeHtml = `<span style="color:var(--success);">${disk.remaining_life_percent}%</span> <span class="smart-metric-hint" style="color:var(--text-dim);">(Hao mòn: ${disk.wear_percent}%)</span>`;
      } else {
        lifeHtml = `<span style="font-size:0.85rem;color:var(--text-dim);">Hoạt động tốt</span>`;
      }

      let trimButtons = '';
      if (disk.drives && disk.drives.length > 0) {
        trimButtons = disk.drives.map(letter => `
          <button class="btn btn-sm btn-primary btn-run-trim" data-drive="${letter}">
            ⚡ Chạy TRIM Ổ ${letter}:
          </button>
        `).join('');
      }

      return `
        <div class="smart-disk-card">
          <div class="smart-disk-header">
            <div class="smart-disk-info">
              <div class="smart-disk-title" title="${escapeHtml(disk.name)}">
                <svg style="width:19px;height:19px;color:var(--primary);flex-shrink:0;" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="2" width="20" height="8" rx="2" ry="2"/><rect x="2" y="14" width="20" height="8" rx="2" ry="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/></svg>
                <span>${escapeHtml(disk.name)}</span>
              </div>
              <div class="smart-disk-subtitle">
                Phân vùng: <strong>${disk.drives.join(', ') || 'N/A'}</strong> • Dung lượng: <strong>${disk.size_formatted}</strong>
              </div>
            </div>
            <div class="smart-badges">
              <span class="badge" style="background:rgba(59,130,246,0.15);color:var(--secondary);">${escapeHtml(disk.full_type)}</span>
              <span class="badge" style="background:rgba(16,185,129,0.15);color:var(--success);">${escapeHtml(disk.health_status)}</span>
            </div>
          </div>

          <div class="smart-metrics-grid">
            <div class="smart-metric-box">
              <div class="smart-metric-label">Nhiệt Độ Ổ Cứng</div>
              <div class="smart-metric-val">${tempHtml}</div>
            </div>
            <div class="smart-metric-box">
              <div class="smart-metric-label">Tuổi Thọ Còn Lại</div>
              <div class="smart-metric-val">${lifeHtml}</div>
            </div>
            <div class="smart-metric-box">
              <div class="smart-metric-label">Thời Gian Hoạt Động</div>
              <div class="smart-metric-val">
                <span>${disk.power_on_hours ? disk.power_on_hours + ' Giờ' : 'Sẵn sàng'}</span>
              </div>
            </div>
            <div class="smart-metric-box">
              <div class="smart-metric-label">Lỗi Đọc Ghi (Read Errors)</div>
              <div class="smart-metric-val">
                <span style="color:${disk.read_errors ? 'var(--warning)' : 'var(--success)'};">${disk.read_errors ? disk.read_errors + ' Lỗi' : '0 (An toàn)'}</span>
              </div>
            </div>
          </div>

          <div class="smart-disk-actions">
            ${trimButtons}
          </div>
        </div>
      `;
    }).join('');

    // Re-bind TRIM buttons
    container.querySelectorAll('.btn-run-trim').forEach(btn => {
      btn.addEventListener('click', () => {
        const drive = btn.getAttribute('data-drive');
        runDriveTrim(drive, btn);
      });
    });

  } catch (e) {
    container.innerHTML = `<div class="card" style="color:var(--danger);text-align:center;grid-column: 1 / -1;">Lỗi tải dữ liệu S.M.A.R.T: ${e.message}</div>`;
  }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------
async function openInExplorer(path) {
  try {
    const res = await fetch('/api/system/open_explorer', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path })
    });
    const d = await res.json();
    if (d.success) {
      showToast("Đã mở thư mục trong Windows Explorer", 'info');
    } else {
      showToast("Không thể mở đường dẫn này", 'warning');
    }
  } catch (e) {
    showToast(`Lỗi: ${e.message}`, 'danger');
  }
}

function formatBytes(bytes) {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (bytes >= 1024 && i < units.length - 1) {
    bytes /= 1024;
    i++;
  }
  return `${bytes.toFixed(2)} ${units[i]}`;
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

// -----------------------------------------------------------------------------
// Power & Idle Optimization: Zero Resource Mode when Minimized / Hidden to Tray
// -----------------------------------------------------------------------------
window.__setCleanPCBgPaused = function setCleanPCBgPaused(paused) {
  document.documentElement.classList.toggle('is-bg-paused', !!paused);
  if (paused) {
    if (state.memoryPollTimer) {
      clearInterval(state.memoryPollTimer);
      state.memoryPollTimer = null;
    }
    if (state.duplicatePollTimer) {
      clearInterval(state.duplicatePollTimer);
      state.duplicatePollTimer = null;
    }
    if (state.tuningPollTimer) {
      clearInterval(state.tuningPollTimer);
      state.tuningPollTimer = null;
    }
  } else {
    const activeTab = document.querySelector('.nav-item.active');
    const tabId = activeTab ? activeTab.getAttribute('data-tab') : '';
    if (tabId === 'tab-memory') {
      loadMemoryStatus();
      if (!state.memoryPollTimer) {
        state.memoryPollTimer = setInterval(loadMemoryStatus, 2000);
      }
    } else if (tabId === 'tab-tuning') {
      if (state.tuningStatus) {
        renderTuningView(state.tuningStatus);
      }
      runAiSmartScan(true);
      if (!state.tuningPollTimer) {
        state.tuningPollTimer = setInterval(pollTuningTelemetry, 3000);
      }
    }
  }
};

document.addEventListener('visibilitychange', () => {
  window.__setCleanPCBgPaused(document.hidden);
});

// -----------------------------------------------------------------------------
// Performance, NVIDIA GPU & Cooling Tuner Controller
// -----------------------------------------------------------------------------
function syncAiProfileButtons(profile) {
  if (profile) {
    state.aiProfile = profile;
  }
  document.querySelectorAll('.ai-profile-btn').forEach(btn => {
    btn.classList.toggle('active', btn.getAttribute('data-profile') === state.aiProfile);
  });
}

function isAdvisoryFinding(f) {
  return Boolean(f && (f.action_type === 'advisory' || String(f.id || '').startsWith('info:')));
}

async function loadTuningStatus(showFeedback = false, profile = null) {
  try {
    const url = profile
      ? `/api/tuning/status?profile=${encodeURIComponent(profile)}`
      : '/api/tuning/status';
    const res = await fetch(url);
    const data = await res.json();
    if (data.error) throw new Error(data.error);
    state.tuningStatus = data;
    if (data.ai_profile && !profile) {
      syncAiProfileButtons(data.ai_profile);
    }
    renderTuningView(data);
    if (showFeedback) {
      showToast('Đã cập nhật trạng thái GPU & Power Plan mới nhất.', 'info');
    }
  } catch (e) {
    const container = document.getElementById('tuning-groups-container');
    if (container) {
      container.innerHTML = `<div class="card" style="color:var(--danger);text-align:center;">Lỗi tải cấu hình hiệu năng: ${escapeHtml(e.message)}</div>`;
    }
  }
}

function updateTuningTelemetryCards(tele, displayHz, hw, mux) {
  const t = tele || {};
  const setText = (id, text) => {
    const el = document.getElementById(id);
    if (el) el.textContent = text;
  };
  const pstateEl = document.getElementById('tuning-gpu-pstate');
  if (t.available) {
    setText('tuning-gpu-kicker', 'NVIDIA GPU TRỰC TIẾP');
    setText('tuning-gpu-name', t.name || 'NVIDIA GPU');
    if (pstateEl) {
      const utilStr = (t.util_pct !== null && t.util_pct !== undefined) ? ` • ${Math.round(t.util_pct)}%` : '';
      pstateEl.textContent = `P-State ${t.pstate}${utilStr}`;
      pstateEl.style.background = 'rgba(16,185,129,0.15)';
      pstateEl.style.color = 'var(--success)';
    }
  } else {
    setText('tuning-gpu-kicker', 'ĐỒ HỌA & PHẦN CỨNG');
    setText('tuning-gpu-name', (hw && hw.primary_gpu_name) || (mux && mux.active_gpu) || 'Đồ họa tích hợp Windows');
    if (pstateEl) {
      pstateEl.textContent = (hw && hw.form_factor_label) ? hw.form_factor_label : 'iGPU / Active';
      pstateEl.style.background = 'rgba(6,182,212,0.14)';
      pstateEl.style.color = 'var(--primary)';
    }
  }
  setText('tuning-gpu-temp', t.temp_c !== null && t.temp_c !== undefined ? `${t.temp_c.toFixed(1)} °C` : '-- °C');
  setText('tuning-gpu-power', t.power_w !== null && t.power_w !== undefined ? `${t.power_w.toFixed(1)} W` : '-- W');
  setText('tuning-gpu-clock', t.clock_mhz !== null && t.clock_mhz !== undefined ? `${Math.round(t.clock_mhz)} MHz` : '-- MHz');
  setText('tuning-display-hz', displayHz ? `${displayHz} Hz` : '-- Hz');
}

async function pollTuningTelemetry() {
  if (document.hidden || state.isTuningBusy) return;
  try {
    const res = await fetch('/api/tuning/telemetry');
    const data = await res.json();
    if (data.error) return;
    if (data.telemetry && data.telemetry.available === false && state.tuningPollTimer) {
      clearInterval(state.tuningPollTimer);
      state.tuningPollTimer = null;
    }
    const prevHz = state.tuningStatus ? state.tuningStatus.display_hz : null;
    updateTuningTelemetryCards(
      data.telemetry,
      data.display_hz,
      state.tuningStatus ? state.tuningStatus.hardware_profile : null,
      state.tuningStatus ? state.tuningStatus.display_mux : null
    );
    if (state.tuningStatus) {
      state.tuningStatus.telemetry = data.telemetry;
      if (data.display_hz && prevHz && data.display_hz !== prevHz) {
        state.tuningStatus.display_hz = data.display_hz;
        loadTuningStatus(false, state.aiProfile);
      }
    }
  } catch (_) {}
}

function renderTuningView(data) {
  if (!data) return;

  if (data.ai_profile) {
    syncAiProfileButtons(data.ai_profile);
  }

  const adminBanner = document.getElementById('tuning-admin-banner');
  if (adminBanner) {
    adminBanner.style.display = data.is_admin ? 'none' : 'flex';
  }

  const mux = data.display_mux || {};
  const isLaptop = Boolean(data.hardware_profile && data.hardware_profile.is_laptop);
  const muxBanner = document.getElementById('tuning-mux-banner');
  if (muxBanner) {
    muxBanner.style.display = (isLaptop && mux.dgpu_only_active) ? 'flex' : 'none';
  }
  const autoMuxStrip = document.getElementById('ai-automux-strip');
  if (autoMuxStrip) {
    const isDualGpu = Boolean(data.hardware_profile && data.hardware_profile.has_nvidia && data.hardware_profile.has_igpu);
    autoMuxStrip.style.display = isDualGpu ? 'flex' : 'none';
    if (isDualGpu && data.auto_mux) {
      const toggleEl = document.getElementById('toggle-ai-automux');
      if (toggleEl) toggleEl.checked = Boolean(data.auto_mux.enabled);
      const stEl = document.getElementById('ai-automux-status');
      if (stEl) {
        const ts = data.auto_mux.last_switch_str ? ` (${data.auto_mux.last_switch_str})` : '';
        stEl.textContent = `🤖 Auto-MUX AI: ${data.auto_mux.last_action_msg || 'Sẵn sàng theo dõi chuyển đổi card'}${ts}`;
      }
    }
  }
  const igpuShort = mux.igpu_short || 'iGPU';

  const setText = (id, text) => {
    const el = document.getElementById(id);
    if (el) el.textContent = text;
  };
  updateTuningTelemetryCards(data.telemetry, data.display_hz, data.hardware_profile, data.display_mux);

  const summary = data.summary || {};
  setText('tuning-power-scheme', `Power Plan: ${data.power_scheme || 'Balanced'}`);
  setText('tuning-score-pct', `${summary.score_pct ?? 0}%`);
  setText('tuning-score-badge', `${summary.optimal_count ?? 0} / ${summary.total_count ?? 0} tối ưu`);
  setText('tuning-offload-count', `${summary.offload_enabled_count ?? 0}/${summary.offload_total_count ?? 0} app`);
  setText('tuning-offload-badge', `${summary.offload_enabled_count ?? 0} / ${summary.offload_total_count ?? 0} dùng ${igpuShort}`);
  setText('tuning-offload-title', `Ép App Nhẹ Dùng ${igpuShort} (Giữ Card Rời Ngủ Đông Mát)`);

  const groupsContainer = document.getElementById('tuning-groups-container');
  if (groupsContainer) {
    const hasNvidia = Boolean(data.hardware_profile && data.hardware_profile.has_nvidia);
    const groups = (data.groups || []).filter(g => g.id !== 'nvidia' || hasNvidia);
    const settings = data.settings || [];

    groupsContainer.innerHTML = groups.map(group => {
      const items = settings.filter(s => s.group === group.id && s.available);
      if (!items.length) return '';
      const optCount = items.filter(i => i.is_optimal).length;

      const itemsHtml = items.map(item => {
        const disabledAttr = !item.available ? 'disabled' : '';
        const statusPill = !item.available
          ? `<span class="tuning-pill admin">Không khả dụng</span>`
          : (item.is_optimal
              ? `<span class="tuning-pill ok">Đã tối ưu</span>`
              : `<span class="tuning-pill warn">Chưa tối ưu</span>`);
        const adminPill = item.requires_admin && !data.is_admin
          ? `<span class="tuning-pill admin">Cần Admin</span>`
          : '';
        const rebootPill = item.requires_reboot
          ? `<span class="tuning-pill admin">Cần Restart</span>`
          : '';

        let controlHtml = '';
        if (item.type === 'toggle') {
          const checked = item.current ? 'checked' : '';
          controlHtml = `
            <label class="switch">
              <input type="checkbox" class="tuning-toggle-input" data-setting-id="${escapeHtml(item.id)}" ${checked} ${disabledAttr}>
              <span class="slider-toggle"></span>
            </label>
          `;
        } else if (item.type === 'select') {
          const optsHtml = (item.options || []).map(opt => {
            const selected = String(opt.value) === String(item.current) ? 'selected' : '';
            return `<option value="${escapeHtml(String(opt.value))}" ${selected}>${escapeHtml(opt.label)}</option>`;
          }).join('');
          controlHtml = `
            <select class="tuning-select tuning-select-input" data-setting-id="${escapeHtml(item.id)}" ${disabledAttr}>
              ${optsHtml}
            </select>
          `;
        }

        return `
          <div class="tuning-item-row">
            <div class="tuning-item-info">
              <div class="tuning-item-title">
                <span>${escapeHtml(item.label)}</span>
                ${statusPill}${adminPill}${rebootPill}
              </div>
              <div class="tuning-item-desc">${escapeHtml(item.desc)}</div>
            </div>
            <div class="tuning-item-control">${controlHtml}</div>
          </div>
        `;
      }).join('');

      return `
        <div class="card tuning-group-card">
          <div class="tuning-group-head">
            <div>
              <h4>${escapeHtml(group.title)}</h4>
              <p>${escapeHtml(group.subtitle)}</p>
            </div>
            <span class="badge" style="background:rgba(16,185,129,0.12);color:var(--success);">${optCount}/${items.length} tối ưu</span>
          </div>
          <div class="tuning-items-list">${itemsHtml}</div>
        </div>
      `;
    }).filter(Boolean).join('');

    groupsContainer.querySelectorAll('.tuning-toggle-input').forEach(el => {
      el.addEventListener('change', () => {
        applySingleTuning(el.getAttribute('data-setting-id'), el.checked);
      });
    });

    groupsContainer.querySelectorAll('.tuning-select-input').forEach(el => {
      el.addEventListener('change', () => {
        applySingleTuning(el.getAttribute('data-setting-id'), Number(el.value));
      });
    });
  }

  const appsContainer = document.getElementById('tuning-offload-apps-container');
  if (appsContainer) {
    const apps = data.offload_apps || [];
    if (apps.length === 0) {
      appsContainer.innerHTML = `<div style="color:var(--text-muted);font-size:0.84rem;">Chưa phát hiện ứng dụng nền nào cần điều hướng GPU.</div>`;
    } else {
      appsContainer.innerHTML = apps.map(app => `
        <div class="tuning-offload-card" title="${escapeHtml(app.path)}">
          <div class="tuning-offload-meta">
            <div class="tuning-offload-name">${escapeHtml(app.name)}</div>
            <div class="tuning-offload-sub">${app.is_igpu ? `${escapeHtml(igpuShort)} (Power Saving)` : 'Mặc định Windows'} • ${escapeHtml(app.exe_name)}</div>
          </div>
          <label class="switch">
            <input type="checkbox" class="tuning-offload-toggle" data-app-path="${escapeHtml(app.path)}" ${app.is_igpu ? 'checked' : ''}>
            <span class="slider-toggle"></span>
          </label>
        </div>
      `).join('');

      appsContainer.querySelectorAll('.tuning-offload-toggle').forEach(el => {
        el.addEventListener('change', () => {
          toggleOffloadApp(el.getAttribute('data-app-path'), el.checked);
        });
      });
    }
  }
}

async function applySingleTuning(id, value) {
  if (state.isTuningBusy) {
    if (state.tuningStatus) renderTuningView(state.tuningStatus);
    return;
  }
  state.isTuningBusy = true;
  try {
    const res = await fetch('/api/tuning/apply', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id, value })
    });
    const d = await res.json();
    if (d.status) renderTuningView(d.status);
    if (d.success) {
      showToast(d.message || 'Đã cập nhật thiết lập.', d.requires_reboot ? 'warning' : 'success');
      if (!state.isAiBusy) {
        await runAiSmartScan(true, state.aiProfile);
      }
    } else {
      showToast(d.need_admin ? 'Cần chạy CleanPC với quyền Administrator để đổi mục này!' : (d.error || 'Không thể cập nhật thiết lập.'), 'warning');
      await loadTuningStatus(false, state.aiProfile);
    }
  } catch (e) {
    showToast(`Lỗi cập nhật: ${e.message}`, 'danger');
    await loadTuningStatus(false, state.aiProfile);
  } finally {
    state.isTuningBusy = false;
  }
}

async function toggleOffloadApp(path, enabled) {
  if (state.isTuningBusy) {
    if (state.tuningStatus) renderTuningView(state.tuningStatus);
    return;
  }
  state.isTuningBusy = true;
  try {
    const res = await fetch('/api/tuning/toggle_app', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path, enabled })
    });
    const d = await res.json();
    if (d.status) renderTuningView(d.status);
    if (d.success) {
      showToast(d.message, 'success');
      if (!state.isAiBusy) {
        await runAiSmartScan(true, state.aiProfile);
      }
    } else {
      showToast(d.error || 'Không thể thay đổi GPU cho ứng dụng này.', 'warning');
      await loadTuningStatus(false, state.aiProfile);
    }
  } catch (e) {
    showToast(`Lỗi: ${e.message}`, 'danger');
    await loadTuningStatus(false, state.aiProfile);
  } finally {
    state.isTuningBusy = false;
  }
}

async function runOptimizeAllTuning() {
  const btn = document.getElementById('btn-tuning-optimize-all');
  if ((btn && btn.disabled) || state.isTuningBusy || state.isAiBusy) return;
  const origHtml = btn ? btn.innerHTML : '';
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = `<span class="pulse-dot"></span> Đang phân tích & tối ưu AI...`;
  }
  try {
    if (!state.aiAnalysis) {
      await runAiSmartScan(true, state.aiProfile);
    }
    const findings = (state.aiAnalysis && state.aiAnalysis.findings) || [];
    const actionableFindings = findings.filter(f => !isAdvisoryFinding(f));
    if (actionableFindings.length === 0) {
      showToast(
        findings.length === 0
          ? 'Hệ thống đã ở trạng thái tối ưu hoàn hảo (100/100), không có điểm nghẽn nào cần sửa!'
          : 'Chỉ có cảnh báo tham khảo, không có mục tự động tối ưu nào cần áp dụng.',
        'success'
      );
      return;
    }
    if (state.selectedAiFindingIds.size === 0) {
      actionableFindings.forEach(f => state.selectedAiFindingIds.add(f.id));
      document.querySelectorAll('.ai-finding-chk').forEach(chk => {
        chk.checked = true;
      });
      updateAiSelectedCounter();
    }
    await applyAiSmartRecommendations();
  } catch (e) {
    showToast(`Lỗi tối ưu AI: ${e.message}`, 'danger');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = origHtml;
    }
  }
}

async function runRestoreTuningDefaults() {
  if (state.isTuningBusy) return;
  const btn = document.getElementById('btn-tuning-restore');
  const origHtml = btn ? btn.innerHTML : '';
  state.isTuningBusy = true;
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = `<span class="pulse-dot"></span> Đang khôi phục...`;
  }
  try {
    const res = await fetch('/api/tuning/restore', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    const d = await res.json();
    if (d.status) renderTuningView(d.status);
    showToast(d.message || 'Đã khôi phục cấu hình mặc định.', d.success ? 'success' : 'warning');
    await runAiSmartScan(true, state.aiProfile);
  } catch (e) {
    showToast(`Lỗi khôi phục: ${e.message}`, 'danger');
  } finally {
    state.isTuningBusy = false;
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = origHtml;
    }
  }
}

// -----------------------------------------------------------------------------
// DNS Ping Benchmark & Quick Apply Controller
// -----------------------------------------------------------------------------
async function runDnsPingBenchmark() {
  const btn = document.getElementById('btn-ping-dns');
  const resultsEl = document.getElementById('dns-ping-results');
  if (btn && btn.disabled) return;

  const origText = btn ? btn.textContent : '';
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Đang đo Ping...';
  }
  if (resultsEl) {
    resultsEl.innerHTML = `<span class="dns-hint">Đang đo độ trễ tới 1.1.1.1, 8.8.8.8 và 9.9.9.9...</span>`;
  }

  try {
    const res = await fetch('/api/tuning/ping_dns');
    const data = await res.json();
    if (data.error) throw new Error(data.error);

    const servers = data.servers || [];
    if (!resultsEl) return;
    if (servers.length === 0) {
      resultsEl.innerHTML = `<span class="dns-hint">Không có kết quả đo DNS.</span>`;
      return;
    }

    resultsEl.innerHTML = servers.map(s => {
      const isBest = Boolean(data.best_id && s.id === data.best_id);
      const msText = (s.reachable && s.latency_ms !== null && s.latency_ms !== undefined)
        ? `${Number(s.latency_ms).toFixed(1)} ms`
        : 'Timeout';
      const bestTag = isBest ? `<span class="dns-best-tag">Nhanh nhất</span>` : '';
      return `
        <div class="dns-pill ${isBest ? 'best' : ''} ${!s.reachable ? 'unreachable' : ''}">
          <span class="dns-pill-name">${escapeHtml(s.name)} (${escapeHtml(s.ip)})</span>
          <strong class="dns-pill-ms">${escapeHtml(msText)}</strong>
          ${bestTag}
        </div>
      `;
    }).join('');
  } catch (e) {
    if (resultsEl) {
      resultsEl.innerHTML = `<span class="dns-hint" style="color:var(--danger);">Lỗi đo ping DNS: ${escapeHtml(e.message)}</span>`;
    }
    showToast(`Lỗi đo ping DNS: ${e.message}`, 'danger');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = origText || 'Đo Ping DNS';
    }
  }
}

async function applyDnsPreset(preset) {
  const btns = document.querySelectorAll('.dns-preset-btn');
  btns.forEach(b => { b.disabled = true; });
  try {
    const res = await fetch('/api/tuning/apply_dns', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ preset })
    });
    const d = await res.json();
    if (d.error) throw new Error(d.error);
    if (d.success) {
      btns.forEach(b => {
        b.classList.toggle('active', b.getAttribute('data-dns-preset') === preset);
      });
      showToast(d.message || 'Đã cập nhật DNS thành công.', 'success');
    } else {
      showToast(
        d.need_admin
          ? (d.message || 'Đổi DNS hệ thống yêu cầu quyền Administrator!')
          : (d.message || 'Không thể đổi DNS.'),
        'warning'
      );
    }
  } catch (e) {
    showToast(`Lỗi đổi DNS: ${e.message}`, 'danger');
  } finally {
    btns.forEach(b => { b.disabled = false; });
  }
}

// -----------------------------------------------------------------------------
// AI Smart Diagnostic & Auto-Optimizer Controller
// -----------------------------------------------------------------------------
async function runAiSmartScan(autoSilent = false, profile = null) {
  if (state.isAiBusy) return;
  const btn = document.getElementById('btn-tuning-ai-scan');
  const origHtml = btn ? btn.innerHTML : '';
  const summaryEl = document.getElementById('ai-diagnostic-summary');
  state.isAiBusy = true;

  if (btn && !autoSilent) {
    btn.disabled = true;
    btn.innerHTML = `<span class="pulse-dot"></span> AI đang quét PC...`;
  }
  if (summaryEl && (!state.aiAnalysis || !autoSilent)) {
    summaryEl.innerHTML = `<span class="pulse-dot" style="display:inline-block;margin-right:8px;"></span> AI đang quét CPU, GPU, Mạng, mã độc, đánh cắp token &amp; đào coin ẩn...`;
  }

  try {
    const payload = profile ? { profile } : {};
    const res = await fetch('/api/tuning/ai_analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (data.error) throw new Error(data.error);

    if (data.ai_profile) {
      syncAiProfileButtons(data.ai_profile);
    }
    state.aiAnalysis = data;
    state.selectedAiFindingIds.clear();
    (data.findings || []).forEach(f => {
      if (!isAdvisoryFinding(f)) state.selectedAiFindingIds.add(f.id);
    });
    renderAiDiagnostic(data);

    if (data.status) {
      state.tuningStatus = data.status;
      renderTuningView(data.status);
    }

    if (!autoSilent) {
      if (data.findings_count === 0) {
        showToast('AI quét hoàn tất: PC của bạn đang ở trạng thái tối ưu 100/100!', 'success');
      } else {
        showToast(`AI phát hiện ${data.findings_count} điểm chưa tối ưu có thể xử lý ngay!`, 'info');
      }
    }
  } catch (e) {
    if (summaryEl) {
      summaryEl.textContent = `Lỗi AI quét hệ thống: ${e.message}`;
    }
    if (!autoSilent) {
      showToast(`Lỗi AI phân tích: ${e.message}`, 'danger');
    }
  } finally {
    state.isAiBusy = false;
    if (btn && !autoSilent) {
      btn.disabled = false;
      btn.innerHTML = origHtml;
    }
  }
}

function updateAiSelectedCounter() {
  const countEl = document.getElementById('ai-selected-count');
  const applyBtn = document.getElementById('btn-ai-apply-selected');
  const cnt = state.selectedAiFindingIds.size;
  if (countEl) {
    countEl.textContent = `${cnt} mục đã chọn`;
  }
  if (applyBtn) {
    applyBtn.disabled = cnt === 0;
  }
}

function renderAiDiagnostic(data) {
  if (!data) return;
  const hw = data.hardware_profile || {};
  const tele = data.telemetry || {};
  const dgpuName = tele.available ? tele.name : (hw.primary_gpu_name || 'Đồ họa tích hợp');
  const hzText = data.display_hz ? `${data.display_hz}Hz` : '--Hz';

  const hwEl = document.getElementById('ai-diagnostic-hw');
  if (hwEl) {
    const hwParts = [
      hw.form_factor_label || 'PC Windows',
      hw.cpu_name || 'CPU',
      hw.logical_cores ? `${hw.logical_cores} luồng` : null,
      hw.total_ram_gb ? `${hw.total_ram_gb} GB RAM` : null,
      dgpuName,
      hzText
    ].filter(Boolean);
    hwEl.textContent = hwParts.join(' • ');
  }

  const scoreEl = document.getElementById('ai-diagnostic-score');
  if (scoreEl) {
    const score = Number(data.health_score ?? 0);
    scoreEl.textContent = `${score}/100`;
    scoreEl.classList.remove('ok', 'warn', 'bad');
    scoreEl.classList.add(score >= 90 ? 'ok' : (score >= 60 ? 'warn' : 'bad'));
  }

  const summaryEl = document.getElementById('ai-diagnostic-summary');
  if (summaryEl) {
    summaryEl.textContent = data.ai_summary || '';
  }

  const secStrip = document.getElementById('ai-security-strip');
  const secStatusEl = document.getElementById('ai-security-status');
  const secMetaEl = document.getElementById('ai-security-meta');
  const sec = data.security;
  if (secStrip && secStatusEl && sec) {
    const cnt = Number(sec.threats_count || 0);
    secStrip.classList.remove('clean', 'danger');
    secStrip.classList.add(cnt > 0 ? 'danger' : 'clean');
    secStatusEl.textContent = cnt > 0
      ? `🚨 CẢNH BÁO BẢO MẬT: Phát hiện ${cnt} mối đe dọa (mã độc / đánh cắp token / đào coin ẩn)!`
      : '🛡️ Bảo mật AI: Hệ thống sạch — 0 mã độc, 0 đánh cắp token, 0 đào coin GPU ẩn';
    if (secMetaEl) {
      const sc = sec.scanned || {};
      secMetaEl.textContent = `Đã quét ${sc.processes ?? 0} tiến trình • ${sc.gpu_processes ?? 0} GPU • ${sc.discord_modules ?? 0} Discord • ${sc.startup_entries ?? 0} Startup (${sec.scan_ms ?? 0} ms)`;
    }
  }

  const listEl = document.getElementById('ai-findings-list');
  const footerEl = document.getElementById('ai-diagnostic-footer');
  const findings = data.findings || [];

  if (!listEl) return;

  if (findings.length === 0) {
    listEl.innerHTML = `
      <div class="ai-all-optimal">
        <span>✅ Toàn bộ thiết lập CPU, GPU, phân luồng Game/iGPU, RAM và tệp tạm đều đã đạt chuẩn tối ưu.</span>
      </div>
    `;
    if (footerEl) footerEl.style.display = 'none';
    return;
  }

  const sevLabels = {
    high: 'Quan trọng',
    medium: 'Khuyên tối ưu',
    low: 'Nhẹ'
  };

  let actionableCount = 0;

  listEl.innerHTML = findings.map(f => {
    const advisory = isAdvisoryFinding(f);
    if (!advisory) actionableCount += 1;

    const checked = !advisory && state.selectedAiFindingIds.has(f.id) ? 'checked' : '';
    const isThreat = String(f.action_type || '').startsWith('threat_') || String(f.id || '').includes('threat');
    const sevClass = f.severity === 'high' ? 'high' : (f.severity === 'low' ? 'low' : 'medium');
    const sevText = isThreat ? 'Nguy hiểm' : (sevLabels[f.severity] || 'Khuyên tối ưu');
    const rowThreatClass = isThreat ? ' ai-finding-threat' : '';
    const adminPill = (f.requires_admin && !data.is_admin)
      ? `<span class="tuning-pill admin">Cần Admin</span>`
      : '';
    const advisoryPill = advisory
      ? `<span class="tuning-pill advisory">Cảnh báo</span>`
      : '';

    const bodyHtml = `
      <div class="ai-finding-body">
        <div class="ai-finding-top">
          <span class="ai-sev-pill ${sevClass}">${sevText}</span>
          ${advisoryPill}
          <span class="tuning-pill admin">${escapeHtml(f.category)}</span>
          ${adminPill}
          <strong class="ai-finding-title">${escapeHtml(f.title)}</strong>
        </div>
        <div class="ai-finding-diff">
          <span>Hiện tại: <em>${escapeHtml(f.current_label)}</em></span>
          <span class="ai-arrow">→</span>
          <span class="ai-rec-val">Đề xuất: <strong>${escapeHtml(f.recommended_label)}</strong></span>
        </div>
        <div class="ai-finding-reason">${escapeHtml(f.reason)}</div>
      </div>
    `;

    if (advisory) {
      return `
        <div class="ai-finding-row ai-finding-advisory${rowThreatClass}">
          <span class="ai-advisory-icon" aria-hidden="true">${isThreat ? '🚨' : '⚠️'}</span>
          ${bodyHtml}
        </div>
      `;
    }

    return `
      <label class="ai-finding-row${rowThreatClass}">
        <input type="checkbox" class="custom-checkbox ai-finding-chk" data-finding-id="${escapeHtml(f.id)}" ${checked}>
        ${bodyHtml}
      </label>
    `;
  }).join('');

  listEl.querySelectorAll('.ai-finding-chk').forEach(chk => {
    chk.addEventListener('change', () => {
      const fid = chk.getAttribute('data-finding-id');
      if (chk.checked) {
        state.selectedAiFindingIds.add(fid);
      } else {
        state.selectedAiFindingIds.delete(fid);
      }
      updateAiSelectedCounter();
    });
  });

  if (footerEl) footerEl.style.display = actionableCount > 0 ? 'flex' : 'none';
  updateAiSelectedCounter();
}

async function applyAiSmartRecommendations() {
  if (state.isAiBusy || state.isTuningBusy) return;
  const ids = Array.from(state.selectedAiFindingIds);
  if (ids.length === 0) {
    showToast('Vui lòng chọn ít nhất 1 điểm để AI tối ưu!', 'warning');
    return;
  }

  const btn = document.getElementById('btn-ai-apply-selected');
  const origHtml = btn ? btn.innerHTML : '';
  state.isAiBusy = true;
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = `<span class="pulse-dot"></span> Đang tự động tối ưu...`;
  }

  try {
    const res = await fetch('/api/tuning/ai_apply', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ finding_ids: ids, profile: state.aiProfile })
    });
    const d = await res.json();
    if (d.error) throw new Error(d.error);

    if (d.status) {
      state.tuningStatus = d.status;
      renderTuningView(d.status);
    }
    if (d.analysis) {
      if (d.analysis.ai_profile) {
        syncAiProfileButtons(d.analysis.ai_profile);
      }
      state.aiAnalysis = d.analysis;
      state.selectedAiFindingIds.clear();
      (d.analysis.findings || []).forEach(f => {
        if (!isAdvisoryFinding(f)) state.selectedAiFindingIds.add(f.id);
      });
      renderAiDiagnostic(d.analysis);
    }

    if (d.success) {
      const msg = d.requires_reboot ? `${d.message} (Nên Restart máy 1 lần để HAGS có hiệu lực)` : d.message;
      showToast(msg, 'success');
    } else if (d.partial) {
      showToast(d.message, 'warning');
    } else {
      showToast(d.need_admin ? 'Một số mục cần quyền Administrator để lưu!' : (d.message || 'Không thể áp dụng.'), 'warning');
    }

    loadSystemOverview();
    loadMemoryStatus();
  } catch (e) {
    showToast(`Lỗi khi AI tối ưu: ${e.message}`, 'danger');
  } finally {
    state.isAiBusy = false;
    if (btn) {
      btn.innerHTML = origHtml;
      updateAiSelectedCounter();
    }
  }
}

let _pendingUpdateInfo = null;

async function checkAppUpdate(manual = false) {
  const btn = document.getElementById('btn-check-update');
  const origText = btn ? btn.textContent : '';
  if (manual && btn) {
    btn.disabled = true;
    btn.textContent = '⏳ Đang kiểm tra...';
  }
  try {
    const res = await fetch('/api/app/update_check');
    const data = await res.json();
    const banner = document.getElementById('app-update-banner');
    if (data && data.available) {
      _pendingUpdateInfo = data;
      const titleEl = document.getElementById('app-update-title');
      const notesEl = document.getElementById('app-update-notes');
      if (titleEl) titleEl.textContent = `Có phiên bản mới v${data.latest_version} (hiện tại v${data.current_version})`;
      if (notesEl) notesEl.textContent = data.notes || 'Bấm "Cập Nhật & Mở Lại Ngay" để tự động tải, đóng app cũ và mở bản mới.';
      if (banner) banner.style.display = 'flex';
      if (manual) showToast(data.message || `Có bản mới v${data.latest_version}!`, 'info');
    } else {
      if (banner && manual) banner.style.display = 'none';
      if (manual) showToast((data && data.message) || 'Bạn đang dùng phiên bản mới nhất.', 'success');
    }
  } catch (e) {
    if (manual) showToast(`Không thể kiểm tra cập nhật: ${e.message}`, 'warning');
  } finally {
    if (manual && btn) {
      btn.disabled = false;
      btn.textContent = origText || '🔄 Kiểm tra cập nhật';
    }
  }
}

async function applyAppUpdate() {
  const btn = document.getElementById('btn-apply-update');
  if (!btn) return;
  const origText = btn.innerHTML;
  btn.disabled = true;
  btn.textContent = '⏳ Đang tải bản cập nhật...';
  try {
    const res = await fetch('/api/app/update_apply', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        download_url: (_pendingUpdateInfo && _pendingUpdateInfo.download_url) || '',
        version: (_pendingUpdateInfo && _pendingUpdateInfo.latest_version) || '',
      }),
    });
    const d = await res.json();
    if (d.success) {
      btn.textContent = '🔄 Đang khởi động lại...';
      showToast(d.message || 'Đang tự đóng và mở lại phiên bản mới...', 'success');
    } else {
      btn.disabled = false;
      btn.innerHTML = origText;
      showToast(d.error || 'Không thể cập nhật.', 'danger');
    }
  } catch (e) {
    btn.disabled = false;
    btn.innerHTML = origText;
    showToast(`Lỗi khi cập nhật: ${e.message}`, 'danger');
  }
}

