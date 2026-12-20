// 报告管理 + eduSRC 一键提交工作台
(function () {
    'use strict';

    const REPORTS_POLL_MS = 3000;
    const EDITOR_POLL_MS = 2000;
    const EDUSRC_STATUS_POLL_MS = 6000;

    // ---------- 通用小工具 ----------

    function repT(key, fallback) {
        if (typeof window.t === 'function') {
            try {
                const val = window.t(key);
                if (val && val !== key) return val;
            } catch (_) { /* ignore */ }
        }
        return fallback != null ? fallback : key;
    }

    function repEsc(value) {
        return String(value == null ? '' : value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;');
    }

    function repAttr(value) {
        return repEsc(value).replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    function repTrim(value) {
        return String(value == null ? '' : value).trim();
    }

    function repRuneLen(value) {
        return Array.from(String(value == null ? '' : value)).length;
    }

    function repByEl(id) {
        return document.getElementById(id);
    }

    function repSetVal(id, value) {
        const el = repByEl(id);
        if (el) el.value = value == null ? '' : String(value);
    }

    function repToast(message, type) {
        if (!message) return;
        let stack = document.querySelector('.rep-toast-stack');
        if (!stack) {
            stack = document.createElement('div');
            stack.className = 'rep-toast-stack';
            stack.setAttribute('aria-live', 'polite');
            document.body.appendChild(stack);
        }
        const el = document.createElement('div');
        el.className = 'rep-toast' + (type ? ' is-' + type : '');
        el.setAttribute('role', 'status');
        el.textContent = String(message);
        stack.appendChild(el);
        setTimeout(function () {
            el.remove();
            if (stack && !stack.childElementCount) stack.remove();
        }, 4200);
    }

    async function repRequest(url, options) {
        try {
            const resp = await apiFetch(url, options);
            let data = null;
            const text = await resp.text();
            if (text) {
                try { data = JSON.parse(text); } catch (_) { data = null; }
            }
            if (!resp.ok) {
                const message = (data && (data.error || data.message)) || ('请求失败（HTTP ' + resp.status + '）');
                return { ok: false, status: resp.status, data: data, error: String(message) };
            }
            return { ok: true, status: resp.status, data: data || {}, error: '' };
        } catch (err) {
            return { ok: false, status: 0, data: null, error: (err && err.message) || '网络请求失败' };
        }
    }

    function repOpenModal(id) {
        if (typeof window.openAppModal === 'function') {
            window.openAppModal(id, { display: 'block' });
        } else {
            const el = repByEl(id);
            if (el) el.style.display = 'block';
        }
    }

    function repCloseModal(id) {
        if (typeof window.closeAppModal === 'function') {
            window.closeAppModal(id);
        } else {
            const el = repByEl(id);
            if (el) el.style.display = 'none';
        }
    }

    function repFormatTime(value) {
        if (!value) return '-';
        const d = new Date(value);
        if (isNaN(d.getTime())) return String(value);
        const pad = function (n) { return String(n).padStart(2, '0'); };
        return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) +
            ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
    }

    function repFormatSize(bytes) {
        const n = Number(bytes) || 0;
        if (n < 1024) return n + ' B';
        if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
        return (n / (1024 * 1024)).toFixed(2) + ' MB';
    }

    function repStripMarkdown(md) {
        return String(md || '')
            .replace(/```[\s\S]*?```/g, ' ')
            .replace(/!\[[^\]]*\]\([^)]*\)/g, ' ')
            .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
            .replace(/[#>*_`~|]+/g, ' ')
            .replace(/\s+/g, ' ')
            .trim();
    }

    function repStatusLabel(status) {
        switch (String(status || '')) {
            case 'ready': return repT('reports.status.ready', '已完成');
            case 'generating': return repT('reports.status.generating', '生成中');
            case 'draft': return repT('reports.status.draft', '草稿');
            case 'failed': return repT('reports.status.failed', '生成失败');
            default: return String(status || '-');
        }
    }

    function repStatusBadge(status) {
        const s = String(status || '');
        let cls = 'neutral';
        if (s === 'ready') cls = 'ready';
        else if (s === 'generating') cls = 'generating';
        else if (s === 'draft') cls = 'draft';
        else if (s === 'failed') cls = 'failed';
        return '<span class="rep-badge rep-badge-' + cls + '">' + repEsc(repStatusLabel(s)) + '</span>';
    }

    function repSourceLabel(source) {
        return source === 'generated' || source === 'auto'
            ? repT('reports.source.generated', '自动生成')
            : repT('reports.source.manual', '手动创建');
    }

    function repSeverityBadge(sev) {
        const s = String(sev || '').toLowerCase();
        const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息' };
        const known = ['critical', 'high', 'medium', 'low', 'info'];
        const cls = known.indexOf(s) >= 0 ? 'sev-' + s : 'neutral';
        return '<span class="rep-badge rep-badge-' + cls + '">' + repEsc(labels[s] || sev) + '</span>';
    }

    function repParseMetaError(metaJson) {
        if (!metaJson) return '';
        try {
            const obj = typeof metaJson === 'string' ? JSON.parse(metaJson) : metaJson;
            if (obj && typeof obj === 'object' && obj.error) return String(obj.error);
        } catch (_) { /* ignore */ }
        return '';
    }

    function repGetAuthToken() {
        try {
            if (typeof authToken === 'string' && authToken) return authToken;
        } catch (_) { /* ignore */ }
        try {
            const raw = localStorage.getItem('cyberstrike-auth');
            if (raw) {
                const parsed = JSON.parse(raw);
                if (parsed && parsed.token) return String(parsed.token);
            }
        } catch (_) { /* ignore */ }
        return '';
    }

    async function repDownloadBlob(url, filename) {
        try {
            const resp = await apiFetch(url);
            if (!resp.ok) {
                let message = '下载失败';
                try {
                    const body = await resp.json();
                    if (body && (body.error || body.message)) message = body.error || body.message;
                } catch (_) { /* ignore */ }
                throw new Error(message);
            }
            const blob = await resp.blob();
            const objectUrl = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = objectUrl;
            a.download = filename || 'download';
            a.style.display = 'none';
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(function () { URL.revokeObjectURL(objectUrl); }, 2000);
        } catch (err) {
            repToast((err && err.message) || '下载失败', 'error');
        }
    }

    function repSafeFilename(title, fallback) {
        let name = repTrim(title).replace(/[\\/:*?"<>|]/g, '_').replace(/[\u0000-\u001f]/g, '');
        if (!name) name = fallback || 'report';
        if (repRuneLen(name) > 80) name = Array.from(name).slice(0, 80).join('');
        return name;
    }

    function downloadReportFile(id, title) {
        if (!id) return;
        const filename = repSafeFilename(title, id) + '.md';
        repDownloadBlob('/api/reports/' + encodeURIComponent(id) + '/download', filename);
    }

    function downloadReportAttachment(reportId, attId, filename) {
        if (!reportId || !attId) return;
        repDownloadBlob(
            '/api/reports/' + encodeURIComponent(reportId) + '/attachments/' + encodeURIComponent(attId) + '/download',
            repSafeFilename(filename, 'attachment')
        );
    }

    // ---------- 状态 ----------

    const reportsState = {
        page: 1,
        pageSize: 10,
        q: '',
        status: '',
        source: '',
        total: 0,
        totalPages: 0,
        items: [],
        reqSeq: 0,
        pollTimer: null,
        bound: false,
    };

    const reportEditorState = {
        id: '',
        detail: null,
        open: false,
        tab: 'edit',
        dirty: false,
        saving: false,
        uploading: false,
        pollTimer: null,
        previewTimer: null,
        wasGenerating: false,
        loadSeq: 0,
        bound: false,
    };

    const reportGenState = {
        vulns: [],
        selectedId: '',
        loading: false,
        submitting: false,
        reqSeq: 0,
        bound: false,
        metaPromise: null,
        meta: null,
    };

    // ---------- 报告列表 ----------

    function initReportsPage() {
        const page = repByEl('page-reports');
        if (!page) return;
        const searchEl = repByEl('reports-search-input');
        if (searchEl && searchEl.value !== reportsState.q) searchEl.value = reportsState.q;
        const statusEl = repByEl('reports-status-filter');
        if (statusEl && statusEl.value !== reportsState.status) statusEl.value = reportsState.status;
        const sourceEl = repByEl('reports-source-filter');
        if (sourceEl && sourceEl.value !== reportsState.source) sourceEl.value = reportsState.source;
        updateReportStatActive();
        if (!reportsState.bound) {
            reportsState.bound = true;
            const listEl = repByEl('reports-list');
            if (listEl) {
                listEl.addEventListener('click', onReportsListClick);
                listEl.addEventListener('keydown', function (ev) {
                    if (ev.key !== 'Enter' && ev.key !== ' ') return;
                    const target = ev.target && ev.target.closest ? ev.target.closest('[data-rep-action]') : null;
                    if (!target) return;
                    ev.preventDefault();
                    onReportsListClick(ev);
                });
            }
            const pagEl = repByEl('reports-pagination');
            if (pagEl) {
                pagEl.addEventListener('click', function (ev) {
                    const btn = ev.target && ev.target.closest ? ev.target.closest('[data-rep-page]') : null;
                    if (!btn || btn.disabled) return;
                    const pageNo = parseInt(btn.getAttribute('data-rep-page'), 10);
                    if (Number.isFinite(pageNo)) reportsGoPage(pageNo);
                });
            }
            const statCards = document.querySelectorAll('#page-reports [data-rep-stat]');
            statCards.forEach(function (card) {
                card.addEventListener('keydown', function (ev) {
                    if (ev.key === 'Enter' || ev.key === ' ') {
                        ev.preventDefault();
                        filterReportsByStatus(card.getAttribute('data-rep-stat') || '');
                    }
                });
            });
        }
        loadReports(false);
    }

    function cleanupReportsPage() {
        stopReportsPoll();
        if (edusrcState.open) closeEdusrcWorkbench();
    }

    function stopReportsPoll() {
        if (reportsState.pollTimer) {
            clearInterval(reportsState.pollTimer);
            reportsState.pollTimer = null;
        }
    }

    function scheduleReportsPoll() {
        stopReportsPoll();
        const hasGenerating = reportsState.items.some(function (r) { return r && r.status === 'generating'; });
        if (!hasGenerating) return;
        reportsState.pollTimer = setInterval(function () {
            const pageEl = repByEl('page-reports');
            if (!pageEl) { stopReportsPoll(); return; }
            loadReports(true);
        }, REPORTS_POLL_MS);
    }

    async function loadReports(silent) {
        const listEl = repByEl('reports-list');
        if (!listEl) return;
        if (!silent && !reportsState.items.length) {
            listEl.innerHTML = '<div class="reports-loading">' + repEsc(repT('reports.loading', '加载中…')) + '</div>';
        }
        const params = new URLSearchParams();
        params.set('page', String(reportsState.page));
        params.set('page_size', String(reportsState.pageSize));
        if (reportsState.q) params.set('q', reportsState.q);
        if (reportsState.status) params.set('status', reportsState.status);
        if (reportsState.source) params.set('source', reportsState.source);
        const seq = ++reportsState.reqSeq;
        const res = await repRequest('/api/reports?' + params.toString());
        if (seq !== reportsState.reqSeq) return;
        if (!res.ok) {
            if (!silent) {
                listEl.innerHTML = '<div class="reports-empty"><p>' + repEsc(res.error) + '</p></div>';
                repToast(res.error, 'error');
            }
            return;
        }
        const data = res.data || {};
        reportsState.items = Array.isArray(data.reports) ? data.reports : [];
        reportsState.total = Number(data.total) || 0;
        reportsState.totalPages = Number(data.total_pages) || 0;
        reportsState.page = Number(data.page) || 1;
        if (!reportsState.items.length && reportsState.page > 1 && reportsState.total > 0 && reportsState.totalPages >= 1) {
            reportsState.page = reportsState.totalPages;
            loadReports(silent);
            return;
        }
        renderReportStats(data.stats || {});
        renderReportsList();
        renderReportsPagination();
        scheduleReportsPoll();
    }

    function renderReportStats(stats) {
        const map = {
            'rep-stat-total': stats.total,
            'rep-stat-ready': stats.ready,
            'rep-stat-generating': stats.generating,
            'rep-stat-draft': stats.draft,
            'rep-stat-failed': stats.failed,
            'rep-stat-linked': stats.linked_vulnerability,
        };
        Object.keys(map).forEach(function (id) {
            const el = repByEl(id);
            if (el) el.textContent = String(Number(map[id]) || 0);
        });
    }

    function updateReportStatActive() {
        document.querySelectorAll('#page-reports [data-rep-stat]').forEach(function (card) {
            const value = card.getAttribute('data-rep-stat') || '';
            card.classList.toggle('is-active', value === (reportsState.status || ''));
        });
    }

    function renderReportsList() {
        const listEl = repByEl('reports-list');
        if (!listEl) return;
        if (!reportsState.items.length) {
            const filtered = !!(reportsState.q || reportsState.status || reportsState.source);
            const emptyText = filtered
                ? repT('reports.emptyFiltered', '没有符合当前筛选条件的报告')
                : repT('reports.empty', '暂无报告，点击「一键生成漏洞报告」或「新建报告」开始');
            listEl.innerHTML = '<div class="reports-empty"><p>' + repEsc(emptyText) + '</p></div>';
            return;
        }
        listEl.innerHTML = reportsState.items.map(renderReportCard).join('');
    }

    function renderReportCard(r) {
        if (!r) return '';
        const id = repAttr(r.id);
        const title = repEsc(r.title || repT('reports.untitled', '未命名报告'));
        const canSubmit = typeof hasPermission !== 'function' || hasPermission('report:submit');
        const canDelete = typeof hasPermission !== 'function' || hasPermission('report:delete');
        const meta = [];
        meta.push('<span>ID: <code>' + repEsc(r.id) + '</code></span>');
        meta.push('<span>' + repEsc(repSourceLabel(r.source)) + '</span>');
        if (r.vulnerability_id) {
            meta.push('<span>' + repEsc(repT('reports.linkedVuln', '关联漏洞')) + ': ' + repEsc(r.vulnerability_title || r.vulnerability_id) + '</span>');
        }
        if (r.project_name) {
            meta.push('<span>' + repEsc(repT('reports.project', '项目')) + ': ' + repEsc(r.project_name) + '</span>');
        }
        if (Number(r.attachment_count) > 0) {
            meta.push('<span>' + repEsc(repT('reports.attachments', '附件')) + ': ' + Number(r.attachment_count) + '</span>');
        }
        meta.push('<span>' + repEsc(repT('reports.updatedAt', '更新于')) + ': ' + repEsc(repFormatTime(r.updated_at)) + '</span>');

        const actions = [];
        actions.push('<button type="button" class="btn-primary" data-rep-action="edit" data-rep-id="' + id + '">' + repEsc(repT('reports.open', '打开')) + '</button>');
        actions.push('<button type="button" class="btn-secondary" data-rep-action="download" data-rep-id="' + id + '">' + repEsc(repT('reports.download', '下载')) + '</button>');
        if (r.status === 'ready' && canSubmit) {
            actions.push('<button type="button" class="btn-secondary" data-rep-action="edusrc" data-rep-id="' + id + '">eduSRC ' + repEsc(repT('reports.submitShort', '提交')) + '</button>');
        }
        if (canDelete) {
            actions.push('<button type="button" class="btn-secondary btn-delete" data-rep-action="delete" data-rep-id="' + id + '">' + repEsc(repT('common.delete', '删除')) + '</button>');
        }

        const desc = repTrim(repStripMarkdown(r.content || '')).slice(0, 180);
        return '<div class="report-card">' +
            '<div class="report-card-main">' +
                '<div class="report-card-title-row">' +
                    '<h3 class="report-card-title" role="button" tabindex="0" data-rep-action="edit" data-rep-id="' + id + '">' + title + '</h3>' +
                    repStatusBadge(r.status) +
                    (r.vulnerability_severity ? repSeverityBadge(r.vulnerability_severity) : '') +
                '</div>' +
                (desc ? '<p class="report-card-desc">' + repEsc(desc) + '</p>' : '') +
                '<div class="report-card-meta">' + meta.join('') + '</div>' +
            '</div>' +
            '<div class="report-card-actions">' + actions.join('') + '</div>' +
        '</div>';
    }

    function renderReportsPagination() {
        const el = repByEl('reports-pagination');
        if (!el) return;
        const total = reportsState.total;
        const pages = reportsState.totalPages;
        const page = reportsState.page;
        if (total <= 0 || pages <= 1) {
            el.hidden = true;
            el.innerHTML = '';
            return;
        }
        el.hidden = false;
        el.innerHTML =
            '<button type="button" data-rep-page="' + (page - 1) + '"' + (page <= 1 ? ' disabled' : '') + '>' + repEsc(repT('common.prevPage', '上一页')) + '</button>' +
            '<span>' + repEsc(repT('reports.pageInfo', '第')) + ' ' + page + ' / ' + pages + ' ' + repEsc(repT('reports.pageSuffix', '页')) + ' · ' + repEsc(repT('reports.totalCount', '共')) + ' ' + total + ' ' + repEsc(repT('reports.recordsSuffix', '条')) + '</span>' +
            '<button type="button" data-rep-page="' + (page + 1) + '"' + (page >= pages ? ' disabled' : '') + '>' + repEsc(repT('common.nextPage', '下一页')) + '</button>';
    }

    async function onReportsListClick(ev) {
        const target = ev.target && ev.target.closest ? ev.target.closest('[data-rep-action]') : null;
        if (!target) return;
        const action = target.getAttribute('data-rep-action');
        const id = target.getAttribute('data-rep-id');
        const item = reportsState.items.find(function (r) { return r && r.id === id; });
        if (!item) return;
        if (action === 'edit') {
            openReportEditor(id);
        } else if (action === 'download') {
            downloadReportFile(id, item.title);
        } else if (action === 'edusrc') {
            if (typeof hasPermission === 'function' && !hasPermission('report:submit')) {
                repToast(repT('reports.noSubmitPermission', '当前账号没有 eduSRC 提交权限'), 'warn');
                return;
            }
            if (item.status !== 'ready') {
                repToast(repT('reports.notReadyForSubmit', '只有已完成的报告才能用于 eduSRC 提交'), 'warn');
                return;
            }
            openEdusrcWorkbench(id);
        } else if (action === 'delete') {
            if (typeof hasPermission === 'function' && !hasPermission('report:delete')) {
                repToast(repT('reports.noDeletePermission', '当前账号没有删除报告的权限'), 'warn');
                return;
            }
            if (!window.confirm(repT('reports.confirmDelete', '确定删除报告') + '「' + (item.title || item.id) + '」' + repT('reports.confirmDeleteSuffix', '吗？此操作不可恢复。'))) return;
            const res = await repRequest('/api/reports/' + encodeURIComponent(id), { method: 'DELETE' });
            if (!res.ok) {
                repToast(res.error || repT('reports.deleteFailed', '删除失败'), 'error');
                return;
            }
            repToast(repT('reports.deleted', '报告已删除'), 'success');
            if (reportEditorState.open && reportEditorState.id === id) {
                reportEditorState.dirty = false;
                closeReportEditor();
            }
            loadReports(true);
        }
    }

    function applyReportsFilters() {
        const searchEl = repByEl('reports-search-input');
        const statusEl = repByEl('reports-status-filter');
        const sourceEl = repByEl('reports-source-filter');
        reportsState.q = searchEl ? repTrim(searchEl.value) : '';
        reportsState.status = statusEl ? statusEl.value : '';
        reportsState.source = sourceEl ? sourceEl.value : '';
        reportsState.page = 1;
        updateReportStatActive();
        loadReports(false);
    }

    function resetReportsFilters() {
        reportsState.q = '';
        reportsState.status = '';
        reportsState.source = '';
        reportsState.page = 1;
        repSetVal('reports-search-input', '');
        repSetVal('reports-status-filter', '');
        repSetVal('reports-source-filter', '');
        updateReportStatActive();
        loadReports(false);
    }

    function filterReportsByStatus(status) {
        repSetVal('reports-status-filter', status || '');
        reportsState.status = status || '';
        reportsState.page = 1;
        updateReportStatActive();
        loadReports(false);
    }

    function reportsGoPage(pageNo) {
        if (!Number.isFinite(pageNo) || pageNo < 1) return;
        if (reportsState.totalPages && pageNo > reportsState.totalPages) return;
        reportsState.page = pageNo;
        loadReports(false);
    }

    function refreshReports() {
        loadReports(false);
        if (reportEditorState.open && reportEditorState.id && !reportEditorState.dirty && !reportEditorState.saving) {
            loadReportDetail(reportEditorState.id, { silent: true });
        }
    }

    // ---------- 一键生成漏洞报告 ----------

    async function loadReportMeta(force) {
        if (reportGenState.meta && !force) return reportGenState.meta;
        if (reportGenState.metaPromise) return reportGenState.metaPromise;
        reportGenState.metaPromise = (async function () {
            const res = await repRequest('/api/reports/meta');
            reportGenState.metaPromise = null;
            if (res.ok) reportGenState.meta = res.data || {};
            return reportGenState.meta;
        })();
        return reportGenState.metaPromise;
    }

    function openReportGenerateModal() {
        if (typeof requirePermission === 'function' && !requirePermission('report:write')) return;
        ensureGenerateBindings();
        reportGenState.selectedId = '';
        reportGenState.vulns = [];
        repSetVal('rep-gen-title', '');
        repSetVal('rep-gen-search', '');
        const selectedEl = repByEl('rep-gen-selected');
        if (selectedEl) {
            selectedEl.hidden = true;
            selectedEl.innerHTML = '';
        }
        const submitBtn = repByEl('rep-gen-submit-btn');
        if (submitBtn) submitBtn.disabled = false;
        const roleHint = repByEl('rep-gen-role-hint');
        if (roleHint) roleHint.textContent = '';
        repOpenModal('report-generate-modal');
        loadReportMeta(false).then(function (meta) {
            if (!meta || !roleHint) return;
            const roleName = meta.report_role || '漏洞报告编写';
            roleHint.textContent = meta.report_role_enabled
                ? '将使用已启用的「' + roleName + '」角色撰写报告：角色会在项目对话中自动复现漏洞、截取证据并输出 Markdown 报告。'
                : '「' + roleName + '」角色当前未启用，将回退到默认对话角色撰写报告。';
        });
        searchGenerateVulnerabilities();
    }

    function closeReportGenerateModal() {
        repCloseModal('report-generate-modal');
    }

    function ensureGenerateBindings() {
        if (reportGenState.bound) return;
        reportGenState.bound = true;
        const listEl = repByEl('rep-gen-vuln-list');
        if (!listEl) return;
        listEl.addEventListener('click', function (ev) {
            const item = ev.target && ev.target.closest ? ev.target.closest('[data-rep-vuln-index]') : null;
            if (!item) return;
            const idx = parseInt(item.getAttribute('data-rep-vuln-index'), 10);
            if (Number.isFinite(idx)) selectGenerateVuln(idx);
        });
        listEl.addEventListener('keydown', function (ev) {
            if (ev.key !== 'Enter' && ev.key !== ' ') return;
            const item = ev.target && ev.target.closest ? ev.target.closest('[data-rep-vuln-index]') : null;
            if (!item) return;
            ev.preventDefault();
            const idx = parseInt(item.getAttribute('data-rep-vuln-index'), 10);
            if (Number.isFinite(idx)) selectGenerateVuln(idx);
        });
    }

    async function searchGenerateVulnerabilities() {
        const listEl = repByEl('rep-gen-vuln-list');
        if (!listEl) return;
        const searchEl = repByEl('rep-gen-search');
        const q = searchEl ? repTrim(searchEl.value) : '';
        listEl.innerHTML = '<div class="reports-loading">' + repEsc(repT('reports.loading', '加载中…')) + '</div>';
        const params = new URLSearchParams();
        params.set('limit', '50');
        params.set('summary', 'true');
        params.set('group_by', 'none');
        if (q) params.set('search', q);
        const seq = ++reportGenState.reqSeq;
        const res = await repRequest('/api/vulnerabilities?' + params.toString());
        if (seq !== reportGenState.reqSeq) return;
        if (!res.ok) {
            listEl.innerHTML = '<div class="reports-empty"><p>' + repEsc(res.error) + '</p></div>';
            return;
        }
        const vulns = Array.isArray(res.data.vulnerabilities) ? res.data.vulnerabilities : [];
        reportGenState.vulns = vulns;
        if (!vulns.length) {
            listEl.innerHTML = '<div class="reports-empty"><p>' + repEsc(q ? '没有匹配的漏洞' : '暂无漏洞记录，请先在漏洞管理中录入漏洞') + '</p></div>';
            renderGenerateSelected();
            return;
        }
        listEl.innerHTML = vulns.map(function (v, i) {
            const selected = v.id === reportGenState.selectedId;
            const metaParts = ['<span>ID: ' + repEsc(v.id) + '</span>'];
            if (v.severity) metaParts.push('<span>' + repEsc(v.severity) + '</span>');
            if (v.status) metaParts.push('<span>' + repEsc(v.status) + '</span>');
            if (v.type) metaParts.push('<span>' + repEsc(v.type) + '</span>');
            if (v.target) metaParts.push('<span>' + repEsc(v.target) + '</span>');
            return '<div class="rep-vuln-item' + (selected ? ' is-selected' : '') + '" role="option" tabindex="0" aria-selected="' + (selected ? 'true' : 'false') + '" data-rep-vuln-index="' + i + '">' +
                '<input type="radio" name="rep-gen-vuln-radio" tabindex="-1" aria-hidden="true"' + (selected ? ' checked' : '') + '>' +
                '<div class="rep-vuln-item-body">' +
                    '<div class="rep-vuln-item-title">' + repEsc(v.title || '未命名漏洞') + '</div>' +
                    '<div class="rep-vuln-item-meta">' + metaParts.join('') + '</div>' +
                '</div>' +
            '</div>';
        }).join('');
        renderGenerateSelected();
    }

    function selectGenerateVuln(index) {
        const vuln = reportGenState.vulns[index];
        if (!vuln) return;
        reportGenState.selectedId = vuln.id;
        const listEl = repByEl('rep-gen-vuln-list');
        if (listEl) {
            listEl.querySelectorAll('.rep-vuln-item').forEach(function (el) {
                const idx = parseInt(el.getAttribute('data-rep-vuln-index'), 10);
                const active = idx === index;
                el.classList.toggle('is-selected', active);
                el.setAttribute('aria-selected', active ? 'true' : 'false');
                const radio = el.querySelector('input[type="radio"]');
                if (radio) radio.checked = active;
            });
        }
        renderGenerateSelected();
    }

    function renderGenerateSelected() {
        const box = repByEl('rep-gen-selected');
        if (!box) return;
        const vuln = reportGenState.vulns.find(function (v) { return v.id === reportGenState.selectedId; });
        if (!vuln) {
            box.hidden = true;
            box.innerHTML = '';
            return;
        }
        const parts = [];
        parts.push('<div><strong>' + repEsc(vuln.title || '未命名漏洞') + '</strong></div>');
        parts.push('<div>漏洞 ID：<code>' + repEsc(vuln.id) + '</code>' +
            (vuln.severity ? ' · 危害：' + repEsc(vuln.severity) : '') +
            (vuln.target ? ' · 目标：' + repEsc(vuln.target) : '') + '</div>');
        if (vuln.project_id) parts.push('<div>所属项目 ID：<code>' + repEsc(vuln.project_id) + '</code></div>');
        box.innerHTML = parts.join('');
        box.hidden = false;
    }

    async function submitReportGenerate() {
        if (reportGenState.submitting) return;
        if (typeof requirePermission === 'function' && !requirePermission('report:write')) return;
        if (!reportGenState.selectedId) {
            repToast('请先在上方列表中选择一个漏洞', 'warn');
            return;
        }
        const titleEl = repByEl('rep-gen-title');
        const title = titleEl ? repTrim(titleEl.value) : '';
        const btn = repByEl('rep-gen-submit-btn');
        reportGenState.submitting = true;
        if (btn) btn.disabled = true;
        try {
            const res = await repRequest('/api/reports/generate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ vulnerability_id: reportGenState.selectedId, title: title }),
            });
            if (res.ok && res.data && res.data.report) {
                const reportId = res.data.report.id;
                closeReportGenerateModal();
                repToast(repT('reports.generate.started', '已发起报告生成对话，可在编辑器中查看进度'), 'success');
                loadReports(true);
                if (reportId) openReportEditor(reportId);
                return;
            }
            if (res.status === 409 && res.data && res.data.report_id) {
                closeReportGenerateModal();
                repToast(res.error || '该漏洞已有正在生成的报告', 'warn');
                openReportEditor(res.data.report_id);
                return;
            }
            repToast(res.error || '启动生成失败', 'error');
        } finally {
            reportGenState.submitting = false;
            if (btn) btn.disabled = false;
        }
    }

    // ---------- 新建报告 ----------

    async function openReportCreateModal() {
        if (typeof requirePermission === 'function' && !requirePermission('report:write')) return;
        repSetVal('rep-create-title', '');
        repSetVal('rep-create-content', '');
        const vulnSelect = repByEl('rep-create-vuln');
        if (vulnSelect) vulnSelect.innerHTML = '<option value="">不关联漏洞</option>';
        const btn = repByEl('rep-create-submit-btn');
        if (btn) btn.disabled = false;
        repOpenModal('report-create-modal');
        if (!vulnSelect) return;
        const res = await repRequest('/api/vulnerabilities?limit=100&summary=true&group_by=none');
        if (!res.ok) return;
        const vulns = Array.isArray(res.data.vulnerabilities) ? res.data.vulnerabilities : [];
        const options = ['<option value="">不关联漏洞</option>'];
        vulns.forEach(function (v) {
            const label = (v.title || '未命名漏洞') + (v.target ? ' · ' + v.target : '');
            options.push('<option value="' + repAttr(v.id) + '">' + repEsc(label) + '</option>');
        });
        vulnSelect.innerHTML = options.join('');
    }

    function closeReportCreateModal() {
        repCloseModal('report-create-modal');
    }

    async function submitReportCreate() {
        if (typeof requirePermission === 'function' && !requirePermission('report:write')) return;
        const titleEl = repByEl('rep-create-title');
        const contentEl = repByEl('rep-create-content');
        const vulnEl = repByEl('rep-create-vuln');
        const title = titleEl ? repTrim(titleEl.value) : '';
        const content = contentEl ? contentEl.value : '';
        const vulnId = vulnEl ? vulnEl.value : '';
        if (!title) {
            repToast('请输入报告标题', 'warn');
            if (titleEl) titleEl.focus();
            return;
        }
        if (repRuneLen(title) > 300) {
            repToast('报告标题不能超过 300 个字符', 'warn');
            return;
        }
        const btn = repByEl('rep-create-submit-btn');
        if (btn) btn.disabled = true;
        try {
            const payload = { title: title, content: content };
            if (vulnId) payload.vulnerability_id = vulnId;
            const res = await repRequest('/api/reports', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
            });
            if (!res.ok) {
                repToast(res.error || '创建报告失败', 'error');
                return;
            }
            const reportId = res.data && res.data.report ? res.data.report.id : '';
            closeReportCreateModal();
            repToast('报告已创建', 'success');
            loadReports(true);
            if (reportId) openReportEditor(reportId);
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    // ---------- 报告编辑器 ----------

    function ensureReportEditorBindings() {
        const modal = repByEl('report-editor-modal');
        if (!modal || reportEditorState.bound) return;
        reportEditorState.bound = true;
        const contentEl = repByEl('report-editor-content');
        if (contentEl) {
            contentEl.addEventListener('input', function () {
                reportEditorState.dirty = true;
                if (reportEditorState.tab !== 'edit') updateReportPreview(false);
            });
        }
        const titleInput = repByEl('report-editor-title-input');
        if (titleInput) {
            titleInput.addEventListener('input', function () {
                reportEditorState.dirty = true;
            });
        }
        const attList = repByEl('report-attachments-list');
        if (attList) {
            attList.addEventListener('click', function (ev) {
                const btn = ev.target && ev.target.closest ? ev.target.closest('[data-rep-att-action]') : null;
                if (!btn) return;
                const action = btn.getAttribute('data-rep-att-action');
                const attId = btn.getAttribute('data-rep-att-id');
                if (action === 'download') {
                    const att = findEditorAttachment(attId);
                    downloadReportAttachment(reportEditorState.id, attId, att ? att.filename : 'attachment');
                } else if (action === 'delete') {
                    deleteReportAttachment(attId);
                }
            });
        }
        modal.addEventListener('keydown', function (ev) {
            if ((ev.ctrlKey || ev.metaKey) && !ev.shiftKey && !ev.altKey && (ev.key === 's' || ev.key === 'S')) {
                ev.preventDefault();
                saveReportEditor();
            }
        });
    }

    function findEditorAttachment(attId) {
        const detail = reportEditorState.detail;
        if (!detail || !Array.isArray(detail.attachments)) return null;
        return detail.attachments.find(function (a) { return a && a.id === attId; }) || null;
    }

    function isDetailGenerating(detail) {
        if (!detail) return false;
        if (detail.generating) return true;
        return !!(detail.report && detail.report.status === 'generating');
    }

    function stopEditorPoll() {
        if (reportEditorState.pollTimer) {
            clearInterval(reportEditorState.pollTimer);
            reportEditorState.pollTimer = null;
        }
    }

    function startEditorPoll() {
        if (reportEditorState.pollTimer) return;
        const id = reportEditorState.id;
        reportEditorState.pollTimer = setInterval(function () {
            if (!reportEditorState.open || reportEditorState.id !== id) {
                stopEditorPoll();
                return;
            }
            loadReportDetail(id, { poll: true });
        }, EDITOR_POLL_MS);
    }

    function openReportEditor(id) {
        id = repTrim(id);
        if (!id) return;
        ensureReportEditorBindings();
        stopEditorPoll();
        reportEditorState.id = id;
        reportEditorState.detail = null;
        reportEditorState.open = true;
        reportEditorState.dirty = false;
        reportEditorState.saving = false;
        reportEditorState.wasGenerating = false;
        repSetVal('report-editor-title-input', '');
        repSetVal('report-editor-content', '');
        const titleInput = repByEl('report-editor-title-input');
        if (titleInput) titleInput.disabled = true;
        const contentEl = repByEl('report-editor-content');
        if (contentEl) contentEl.disabled = true;
        const heading = repByEl('report-editor-heading');
        if (heading) heading.textContent = '报告编辑';
        const metaEl = repByEl('report-editor-meta');
        if (metaEl) metaEl.innerHTML = '<span>' + repEsc(repT('reports.loading', '加载中…')) + '</span>';
        const attList = repByEl('report-attachments-list');
        if (attList) attList.innerHTML = '';
        const previewEl = repByEl('report-editor-preview');
        if (previewEl) previewEl.innerHTML = '';
        const progressBox = repByEl('report-editor-progress');
        if (progressBox) {
            progressBox.hidden = true;
            progressBox.classList.remove('is-error');
        }
        updateEditorButtons(true);
        switchReportEditorTab('edit');
        repOpenModal('report-editor-modal');
        loadReportDetail(id, { initial: true });
    }

    function closeReportEditor() {
        if (reportEditorState.dirty && !reportEditorState.saving) {
            if (!window.confirm(repT('reports.editor.unsavedConfirm', '报告有未保存的修改，确定关闭吗？'))) return;
        }
        stopEditorPoll();
        if (reportEditorState.previewTimer) {
            clearTimeout(reportEditorState.previewTimer);
            reportEditorState.previewTimer = null;
        }
        reportEditorState.open = false;
        reportEditorState.id = '';
        reportEditorState.detail = null;
        reportEditorState.dirty = false;
        repCloseModal('report-editor-modal');
    }

    async function loadReportDetail(id, opts) {
        opts = opts || {};
        const seq = ++reportEditorState.loadSeq;
        const res = await repRequest('/api/reports/' + encodeURIComponent(id));
        if (seq !== reportEditorState.loadSeq) return;
        if (!reportEditorState.open || reportEditorState.id !== id) return;
        if (!res.ok) {
            if (opts.poll) {
                if (res.status === 404) {
                    stopEditorPoll();
                    repToast(res.error || '报告不存在', 'error');
                }
                return;
            }
            const metaEl = repByEl('report-editor-meta');
            if (metaEl) metaEl.innerHTML = '<span>' + repEsc(res.error) + '</span>';
            repToast(res.error || '加载报告失败', 'error');
            return;
        }
        const detail = res.data || {};
        const report = detail.report || {};
        const generating = isDetailGenerating(detail);
        const prevStatus = reportEditorState.detail && reportEditorState.detail.report ? reportEditorState.detail.report.status : '';

        if (opts.poll && generating) {
            reportEditorState.detail = detail;
            renderEditorMeta(report);
            renderEditorProgress(report, detail);
            updateEditorButtons(true);
            return;
        }

        const wasGenerating = reportEditorState.wasGenerating || prevStatus === 'generating';
        const force = !!opts.initial || !!opts.poll || wasGenerating || !reportEditorState.dirty;
        applyDetailToEditor(detail, { force: force });
        reportEditorState.detail = detail;

        if (generating) {
            const justStarted = !reportEditorState.wasGenerating;
            reportEditorState.wasGenerating = true;
            reportEditorState.dirty = false;
            startEditorPoll();
            if (justStarted && !opts.poll) {
                appendReportProgressPreview('已发起报告生成，等待报告角色输出…');
            }
        } else {
            const justFinished = reportEditorState.wasGenerating || prevStatus === 'generating';
            reportEditorState.wasGenerating = false;
            stopEditorPoll();
            if (justFinished) {
                reportEditorState.dirty = false;
                if (report.status === 'ready') {
                    repToast(repT('reports.editor.generated', '报告生成完成'), 'success');
                } else if (report.status === 'failed') {
                    const errMsg = repParseMetaError(report.meta_json) || '未知错误';
                    repToast(repT('reports.editor.generateFailed', '报告生成失败') + '：' + errMsg, 'error');
                }
                loadReports(true);
            }
        }
    }

    function appendReportProgressPreview(text) {
        const logEl = repByEl('report-editor-progress-log');
        const box = repByEl('report-editor-progress');
        if (!logEl || !box) return;
        box.hidden = false;
        box.classList.remove('is-error');
        const row = document.createElement('div');
        row.textContent = text;
        logEl.appendChild(row);
        logEl.scrollTop = logEl.scrollHeight;
    }

    function applyDetailToEditor(detail, opts) {
        opts = opts || {};
        const report = detail.report || {};
        const attachments = Array.isArray(detail.attachments) ? detail.attachments : [];
        const generating = isDetailGenerating(detail);
        const heading = repByEl('report-editor-heading');
        if (heading) heading.textContent = '报告编辑' + (report.id ? ' · ' + report.id : '');
        const titleInput = repByEl('report-editor-title-input');
        if (titleInput) {
            if (opts.force || !reportEditorState.dirty) titleInput.value = report.title || '';
            titleInput.disabled = generating;
        }
        const contentEl = repByEl('report-editor-content');
        if (contentEl) {
            if (opts.force || !reportEditorState.dirty) contentEl.value = report.content || '';
            contentEl.disabled = generating;
        }
        renderEditorMeta(report);
        renderEditorProgress(report, detail);
        renderEditorAttachments(report.id, attachments);
        updateReportPreview(true);
        updateEditorButtons(generating);
    }

    function renderEditorMeta(report) {
        const metaEl = repByEl('report-editor-meta');
        if (!metaEl) return;
        const parts = [];
        parts.push('<span>ID: <code>' + repEsc(report.id || '') + '</code></span>');
        parts.push(repStatusBadge(report.status));
        if (report.source) parts.push('<span>' + repEsc(repT('reports.sourceLabel', '来源')) + ': ' + repEsc(repSourceLabel(report.source)) + '</span>');
        if (report.vulnerability_id) {
            parts.push('<span>' + repEsc(repT('reports.linkedVuln', '关联漏洞')) + ': ' + repEsc(report.vulnerability_title || report.vulnerability_id) + ' <code>' + repEsc(report.vulnerability_id) + '</code></span>');
        }
        if (report.project_name || report.project_id) {
            parts.push('<span>' + repEsc(repT('reports.project', '项目')) + ': ' + repEsc(report.project_name || report.project_id) + '</span>');
        }
        if (report.conversation_id) {
            parts.push('<span>' + repEsc(repT('reports.conversation', '对话')) + ': <code>' + repEsc(report.conversation_id) + '</code></span>');
        }
        if (report.file_path) {
            parts.push('<span>' + repEsc(repT('reports.file', '文件')) + ': <code>' + repEsc(report.file_path) + '</code></span>');
        }
        parts.push('<span>' + repEsc(repT('reports.createdAt', '创建于')) + ': ' + repEsc(repFormatTime(report.created_at)) + '</span>');
        parts.push('<span>' + repEsc(repT('reports.updatedAt', '更新于')) + ': ' + repEsc(repFormatTime(report.updated_at)) + '</span>');
        metaEl.innerHTML = parts.join('');
    }

    function renderEditorProgress(report, detail) {
        const box = repByEl('report-editor-progress');
        const titleEl = repByEl('report-editor-progress-title');
        const logEl = repByEl('report-editor-progress-log');
        const cancelBtn = repByEl('report-editor-cancel-btn');
        if (!box) return;
        const generating = isDetailGenerating(detail);
        const metaError = !generating && report.status === 'failed' ? repParseMetaError(report.meta_json) : '';
        const progress = Array.isArray(detail && detail.progress) ? detail.progress.slice() : [];
        if (metaError) progress.push((repT('reports.editor.errorPrefix', '错误') || '错误') + '：' + metaError);
        if (!generating && !metaError && !progress.length) {
            box.hidden = true;
            box.classList.remove('is-error');
            return;
        }
        box.hidden = false;
        box.classList.toggle('is-error', !!metaError);
        if (titleEl) {
            titleEl.textContent = generating
                ? repT('reports.editor.generating', '正在生成报告…（可关闭窗口，后台会继续生成）')
                : (metaError ? repT('reports.editor.generateFailed', '报告生成失败') : repT('reports.editor.progressLog', '生成记录'));
        }
        if (cancelBtn) cancelBtn.hidden = !generating;
        if (logEl) {
            if (!progress.length) {
                logEl.innerHTML = '<div>正在等待报告角色输出…</div>';
            } else {
                logEl.innerHTML = progress.map(function (line) {
                    const text = String(line == null ? '' : line);
                    const isErr = text.indexOf('错误：') === 0 || text.indexOf('错误:') === 0;
                    return '<div' + (isErr ? ' class="is-error"' : '') + '>' + repEsc(text) + '</div>';
                }).join('');
            }
            logEl.scrollTop = logEl.scrollHeight;
        }
    }

    function renderEditorAttachments(reportId, attachments) {
        const listEl = repByEl('report-attachments-list');
        if (!listEl) return;
        if (!attachments.length) {
            listEl.innerHTML = '<div class="form-hint">' + repEsc(repT('reports.editor.noAttachments', '暂无附件（eduSRC 仅支持 .txt / .py，单个不超过 5MB）')) + '</div>';
            return;
        }
        listEl.innerHTML = attachments.map(function (a) {
            return '<div class="rep-attachment-item">' +
                '<span class="rep-attachment-name">' + repEsc(a.filename || 'attachment') + '</span>' +
                '<span class="rep-attachment-size">' + repEsc(repFormatSize(a.size_bytes)) + '</span>' +
                '<button type="button" data-rep-att-action="download" data-rep-att-id="' + repAttr(a.id) + '">' + repEsc(repT('reports.download', '下载')) + '</button>' +
                '<button type="button" class="is-danger" data-rep-att-action="delete" data-rep-att-id="' + repAttr(a.id) + '">' + repEsc(repT('common.delete', '删除')) + '</button>' +
            '</div>';
        }).join('');
    }

    function updateEditorButtons(generatingOverride) {
        const st = reportEditorState;
        const detail = st.detail;
        const generating = generatingOverride != null ? !!generatingOverride : isDetailGenerating(detail);
        const saveBtn = repByEl('report-editor-save-btn');
        if (saveBtn) saveBtn.disabled = !detail || generating || st.saving;
        const cancelBtn = repByEl('report-editor-cancel-btn');
        if (cancelBtn && generatingOverride != null) cancelBtn.hidden = !generating;
    }

    function switchReportEditorTab(tab) {
        if (tab !== 'preview' && tab !== 'split') tab = 'edit';
        reportEditorState.tab = tab;
        const panes = repByEl('report-editor-panes');
        if (panes) {
            panes.classList.remove('mode-edit', 'mode-preview', 'mode-split');
            panes.classList.add('mode-' + tab);
        }
        document.querySelectorAll('#report-editor-modal .rep-tab-btn').forEach(function (btn) {
            const active = btn.getAttribute('data-rep-tab') === tab;
            btn.classList.toggle('is-active', active);
            btn.setAttribute('aria-selected', active ? 'true' : 'false');
        });
        if (tab !== 'edit') updateReportPreview(true);
    }

    function updateReportPreview(immediate) {
        const contentEl = repByEl('report-editor-content');
        const previewEl = repByEl('report-editor-preview');
        if (!contentEl || !previewEl) return;
        const render = function () {
            const text = contentEl.value || '';
            if (!repTrim(text)) {
                previewEl.innerHTML = '<p class="form-hint">' + repEsc(repT('reports.editor.emptyPreview', '暂无内容可预览')) + '</p>';
                return;
            }
            let html = '';
            if (typeof window.formatMarkdown === 'function') {
                html = window.formatMarkdown(text, { profile: 'chat' });
            } else {
                html = '<pre>' + repEsc(text) + '</pre>';
            }
            previewEl.innerHTML = html || '<p class="form-hint">' + repEsc(repT('reports.editor.emptyPreview', '暂无内容可预览')) + '</p>';
        };
        if (reportEditorState.previewTimer) {
            clearTimeout(reportEditorState.previewTimer);
            reportEditorState.previewTimer = null;
        }
        if (immediate) render();
        else reportEditorState.previewTimer = setTimeout(render, 250);
    }

    async function saveReportEditor() {
        const st = reportEditorState;
        if (st.saving) return;
        const detail = st.detail;
        if (!detail || !detail.report) {
            repToast('报告尚未加载完成', 'warn');
            return;
        }
        if (isDetailGenerating(detail)) {
            repToast(repT('reports.editor.generatingSaveBlocked', '报告正在生成中，请等待生成完成或先取消生成'), 'warn');
            return;
        }
        const titleEl = repByEl('report-editor-title-input');
        const contentEl = repByEl('report-editor-content');
        const title = titleEl ? repTrim(titleEl.value) : '';
        if (!title) {
            repToast(repT('reports.editor.titleRequired', '报告标题不能为空'), 'warn');
            if (titleEl) titleEl.focus();
            return;
        }
        if (repRuneLen(title) > 300) {
            repToast('报告标题不能超过 300 个字符', 'warn');
            return;
        }
        if (typeof requirePermission === 'function' && !requirePermission('report:write')) return;
        st.saving = true;
        updateEditorButtons(false);
        const res = await repRequest('/api/reports/' + encodeURIComponent(st.id), {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ title: title, content: contentEl ? contentEl.value : '' }),
        });
        st.saving = false;
        if (!res.ok) {
            updateEditorButtons(false);
            repToast(res.error || repT('reports.editor.saveFailed', '保存失败'), 'error');
            return;
        }
        st.detail = res.data || st.detail;
        st.dirty = false;
        applyDetailToEditor(st.detail, { force: true });
        repToast(repT('reports.editor.saved', '报告已保存'), 'success');
        loadReports(true);
    }

    async function cancelReportGeneration() {
        const st = reportEditorState;
        if (!st.id) return;
        if (typeof requirePermission === 'function' && !requirePermission('report:write')) return;
        if (!window.confirm(repT('reports.editor.cancelConfirm', '确定取消当前报告生成吗？已生成的部分内容会保留在记录中。'))) return;
        const res = await repRequest('/api/reports/' + encodeURIComponent(st.id) + '/cancel', { method: 'POST' });
        if (!res.ok) {
            repToast(res.error || '取消生成失败', 'error');
            return;
        }
        repToast(repT('reports.editor.cancelRequested', '已请求取消生成'), 'warn');
        st.wasGenerating = false;
        stopEditorPoll();
        st.dirty = false;
        st.detail = res.data || st.detail;
        if (st.detail) applyDetailToEditor(st.detail, { force: true });
        loadReports(true);
    }

    async function deleteReportFromEditor() {
        const st = reportEditorState;
        if (!st.id) return;
        if (typeof requirePermission === 'function' && !requirePermission('report:delete')) return;
        const title = st.detail && st.detail.report ? st.detail.report.title : st.id;
        if (!window.confirm(repT('reports.confirmDelete', '确定删除报告') + '「' + (title || st.id) + '」' + repT('reports.confirmDeleteSuffix', '吗？此操作不可恢复。'))) return;
        const res = await repRequest('/api/reports/' + encodeURIComponent(st.id), { method: 'DELETE' });
        if (!res.ok) {
            repToast(res.error || repT('reports.deleteFailed', '删除失败'), 'error');
            return;
        }
        repToast(repT('reports.deleted', '报告已删除'), 'success');
        st.dirty = false;
        closeReportEditor();
        loadReports(true);
    }

    function downloadCurrentReport() {
        const st = reportEditorState;
        if (!st.id) return;
        const title = st.detail && st.detail.report ? st.detail.report.title : st.id;
        downloadReportFile(st.id, title);
    }

    async function uploadReportAttachmentFromEditor(input) {
        if (!input || !input.files || !input.files.length) return;
        const st = reportEditorState;
        const file = input.files[0];
        const reset = function () { try { input.value = ''; } catch (_) { /* ignore */ } };
        if (!st.id) { reset(); return; }
        if (st.uploading) { reset(); return; }
        const name = file.name || '';
        const lower = name.toLowerCase();
        if (!lower.endsWith('.txt') && !lower.endsWith('.py')) {
            repToast('eduSRC 仅支持 .txt 或 .py 附件', 'warn');
            reset();
            return;
        }
        if (file.size > 5 * 1024 * 1024) {
            repToast('附件大小不能超过 5MB', 'warn');
            reset();
            return;
        }
        if (typeof requirePermission === 'function' && !requirePermission('report:write')) { reset(); return; }
        st.uploading = true;
        try {
            const formData = new FormData();
            formData.append('file', file, name);
            const resp = await apiFetch('/api/reports/' + encodeURIComponent(st.id) + '/attachments', {
                method: 'POST',
                body: formData,
            });
            let data = null;
            try { data = await resp.json(); } catch (_) { data = null; }
            if (!resp.ok) {
                repToast((data && (data.error || data.message)) || '附件上传失败', 'error');
                return;
            }
            if (!st.detail) st.detail = { report: null, attachments: [], generating: false };
            if (!Array.isArray(st.detail.attachments)) st.detail.attachments = [];
            if (data) st.detail.attachments.push(data);
            renderEditorAttachments(st.id, st.detail.attachments);
            repToast('附件已上传：' + ((data && data.filename) || name), 'success');
            loadReports(true);
        } catch (err) {
            repToast((err && err.message) || '附件上传失败', 'error');
        } finally {
            st.uploading = false;
            reset();
        }
    }

    async function deleteReportAttachment(attId) {
        const st = reportEditorState;
        if (!st.id || !attId) return;
        if (typeof requirePermission === 'function' && !requirePermission('report:write')) return;
        const att = findEditorAttachment(attId);
        if (!window.confirm('确定删除附件「' + ((att && att.filename) || attId) + '」吗？')) return;
        const res = await repRequest(
            '/api/reports/' + encodeURIComponent(st.id) + '/attachments/' + encodeURIComponent(attId),
            { method: 'DELETE' }
        );
        if (!res.ok) {
            repToast(res.error || '删除附件失败', 'error');
            return;
        }
        if (st.detail && Array.isArray(st.detail.attachments)) {
            st.detail.attachments = st.detail.attachments.filter(function (a) { return a && a.id !== attId; });
            renderEditorAttachments(st.id, st.detail.attachments);
        }
        repToast('附件已删除', 'success');
        loadReports(true);
    }

    function openEdusrcWorkbenchFromEditor() {
        const st = reportEditorState;
        if (!st.id) {
            repToast('请先打开一份报告', 'warn');
            return;
        }
        const detail = st.detail;
        if (detail && detail.report && detail.report.status !== 'ready') {
            repToast(repT('reports.notReadyForSubmit', '只有已完成的报告才能用于 eduSRC 提交'), 'warn');
            return;
        }
        if (st.dirty) {
            repToast('报告有未保存的修改，将使用服务器已保存的内容；如需提交最新内容请先保存', 'warn');
        }
        openEdusrcWorkbench(st.id);
    }

    // ---------- eduSRC 工作台 ----------

    const edusrcState = {
        open: false,
        bound: false,
        meta: null,
        metaLoaded: false,
        metaPromise: null,
        status: null,
        reports: [],
        submissions: [],
        eventSource: null,
        reconnectTimer: null,
        reconnectDelay: 1500,
        statusTimer: null,
        streamStartedAt: 0,
        lastFrameTs: 0,
        frameVisible: false,
        busy: false,
        action: '',
        hasCookies: false,
        vw: 1440,
        vh: 1000,
        firmTimer: null,
        companyTimer: null,
        firmResults: [],
        companyResults: [],
        moveLast: 0,
        submitInFlight: false,
        screenshotUrl: '',
        pollErrors: 0,
    };

    function edusrcActionLabel(action) {
        switch (String(action || '')) {
            case 'login': return '自动登录';
            case 'preview': return '演练预览';
            case 'submit': return '真实提交';
            default: return action || '任务';
        }
    }

    function openEdusrcWorkbench(presetReportId) {
        if (typeof requirePermission === 'function' && !requirePermission(['report:read', 'report:submit'])) return;
        edusrcState.open = true;
        ensureEdusrcBindings();
        repOpenModal('edusrc-workbench-modal');
        loadEdusrcMeta();
        refreshEdusrcStatus();
        edusrcRefreshReports(presetReportId);
        edusrcRefreshSubmissions();
        connectEdusrcStream();
        startEdusrcStatusPoll();
    }

    function closeEdusrcWorkbench() {
        edusrcState.open = false;
        disconnectEdusrcStream();
        if (edusrcState.statusTimer) {
            clearInterval(edusrcState.statusTimer);
            edusrcState.statusTimer = null;
        }
        if (edusrcState.reconnectTimer) {
            clearTimeout(edusrcState.reconnectTimer);
            edusrcState.reconnectTimer = null;
        }
        if (edusrcState.firmTimer) { clearTimeout(edusrcState.firmTimer); edusrcState.firmTimer = null; }
        if (edusrcState.companyTimer) { clearTimeout(edusrcState.companyTimer); edusrcState.companyTimer = null; }
        hideLookup('edusrc-firm-results');
        hideLookup('edusrc-company-results');
        repCloseModal('edusrc-workbench-modal');
    }

    function startEdusrcStatusPoll() {
        if (edusrcState.statusTimer) clearInterval(edusrcState.statusTimer);
        edusrcState.statusTimer = setInterval(function () {
            if (!edusrcState.open) {
                if (edusrcState.statusTimer) {
                    clearInterval(edusrcState.statusTimer);
                    edusrcState.statusTimer = null;
                }
                return;
            }
            refreshEdusrcStatus();
        }, EDUSRC_STATUS_POLL_MS);
    }

    function connectEdusrcStream() {
        disconnectEdusrcStream();
        if (typeof EventSource === 'undefined') {
            appendEdusrcLog('warn', '当前浏览器不支持 SSE，实时画面不可用');
            return;
        }
        const token = repGetAuthToken();
        const url = '/api/edusrc/stream' + (token ? '?token=' + encodeURIComponent(token) : '');
        edusrcState.streamStartedAt = Date.now();
        edusrcState.lastFrameTs = 0;
        const logEl = repByEl('edusrc-log');
        if (logEl) logEl.innerHTML = '';
        let es;
        try {
            es = new EventSource(url);
        } catch (_) {
            scheduleEdusrcReconnect();
            return;
        }
        edusrcState.eventSource = es;
        es.onopen = function () {
            edusrcState.reconnectDelay = 1500;
        };
        es.onmessage = function (ev) {
            if (!ev || !ev.data) return;
            let payload = null;
            try { payload = JSON.parse(ev.data); } catch (_) { return; }
            handleEdusrcEvent(payload);
        };
        es.onerror = function () {
            if (edusrcState.eventSource !== es) return;
            disconnectEdusrcStream();
            if (edusrcState.open) {
                appendEdusrcLog('warn', '实时事件流已断开，正在重连…');
                scheduleEdusrcReconnect();
            }
        };
    }

    function disconnectEdusrcStream() {
        const es = edusrcState.eventSource;
        if (!es) return;
        edusrcState.eventSource = null;
        es.onopen = null;
        es.onmessage = null;
        es.onerror = null;
        try { es.close(); } catch (_) { /* ignore */ }
    }

    function scheduleEdusrcReconnect() {
        if (!edusrcState.open || edusrcState.reconnectTimer) return;
        const delay = edusrcState.reconnectDelay || 1500;
        edusrcState.reconnectDelay = Math.min(Math.round(delay * 1.8), 10000);
        edusrcState.reconnectTimer = setTimeout(function () {
            edusrcState.reconnectTimer = null;
            if (edusrcState.open) connectEdusrcStream();
        }, delay);
    }

    function handleEdusrcEvent(ev) {
        if (!ev || !ev.type) return;
        const ts = Number(ev.ts) || 0;
        const fresh = !ts || ts >= edusrcState.streamStartedAt - 1500;
        switch (ev.type) {
            case 'frame':
                applyEdusrcFrame(ev);
                break;
            case 'log':
                appendEdusrcLog(ev.level || 'info', ev.message || '', ts);
                break;
            case 'status':
                if (fresh) applyEdusrcStatusEvent(ev);
                break;
            case 'dialog':
                appendEdusrcLog('warn', '页面弹窗：' + (ev.message || ''), ts);
                break;
            case 'done':
                if (fresh) handleEdusrcDone(ev);
                break;
            default:
                break;
        }
    }

    function applyEdusrcFrame(ev) {
        if (!ev || !ev.image) return;
        const ts = Number(ev.ts) || 0;
        if (ts && ts === edusrcState.lastFrameTs) return;
        if (ts) edusrcState.lastFrameTs = ts;
        const img = repByEl('edusrc-browser-frame');
        if (!img) return;
        img.src = ev.image;
        if (!edusrcState.frameVisible) setEdusrcFrameVisible(true);
    }

    function setEdusrcFrameVisible(visible) {
        edusrcState.frameVisible = !!visible;
        const img = repByEl('edusrc-browser-frame');
        const ph = repByEl('edusrc-browser-placeholder');
        const hint = repByEl('edusrc-browser-hint');
        if (img) {
            if (!visible) img.removeAttribute('src');
            img.hidden = !visible;
        }
        if (ph) ph.hidden = !!visible;
        if (hint) hint.hidden = !visible;
    }

    function appendEdusrcLog(level, text, ts) {
        const logEl = repByEl('edusrc-log');
        if (!logEl) return;
        const levels = ['error', 'warn', 'ok', 'info'];
        const lv = levels.indexOf(level) >= 0 ? level : 'info';
        const row = document.createElement('div');
        row.className = 'log-' + lv;
        const timeSpan = document.createElement('span');
        timeSpan.className = 'log-time';
        const d = ts ? new Date(ts) : new Date();
        timeSpan.textContent = isNaN(d.getTime()) ? '' : d.toLocaleTimeString('zh-CN', { hour12: false });
        row.appendChild(timeSpan);
        row.appendChild(document.createTextNode(' ' + String(text == null ? '' : text)));
        logEl.appendChild(row);
        while (logEl.childElementCount > 300) logEl.removeChild(logEl.firstElementChild);
        logEl.scrollTop = logEl.scrollHeight;
    }

    function applyEdusrcStatusEvent(ev) {
        const data = ev.data || {};
        if (data.running === true) {
            edusrcState.busy = true;
            edusrcState.action = data.action || ev.action || '';
            if (ev.message) appendEdusrcLog('info', ev.message);
        } else if (data.closed === true) {
            edusrcState.busy = false;
            edusrcState.action = '';
            setEdusrcFrameVisible(false);
        } else {
            edusrcState.busy = false;
            edusrcState.action = '';
            if (ev.message) appendEdusrcLog(ev.ok === false ? 'error' : 'info', ev.message);
        }
        updateEdusrcButtons();
        refreshEdusrcStatus();
    }

    function edusrcFormSummaryText(f) {
        if (!f || typeof f !== 'object') return '';
        const parts = [];
        if (f.title) parts.push('标题=' + f.title);
        if (f.category_label || f.category) parts.push('分类=' + (f.category_label || f.category));
        if (f.level) parts.push('等级=' + f.level);
        if (f.firm) parts.push('单位=' + f.firm);
        if (f.company) parts.push('厂商=' + f.company);
        if (f.network) parts.push('网络=' + f.network);
        if (f.attachment) parts.push('附件=' + f.attachment);
        if (Array.isArray(f.images_uploaded) && f.images_uploaded.length) parts.push('图片已上传=' + f.images_uploaded.length);
        if (Array.isArray(f.images_failed) && f.images_failed.length) parts.push('图片上传失败=' + f.images_failed.length);
        parts.push('滑块=' + (f.slider_solved ? '已通过' : '未通过'));
        if (f.captcha_rejected) parts.push('滑块被拒绝');
        if (typeof f.content_length === 'number') parts.push('正文长度=' + f.content_length);
        return '表单摘要：' + parts.join('；');
    }

    function handleEdusrcDone(ev) {
        const ok = ev.ok !== false && !ev.error;
        const action = ev.action || edusrcState.action || '';
        const result = ev.data && typeof ev.data === 'object' ? ev.data : {};
        edusrcState.busy = false;
        edusrcState.action = '';
        if (!ok) {
            const msg = ev.error || ev.message || '执行失败';
            appendEdusrcLog('error', edusrcActionLabel(action) + '失败：' + msg);
            repToast(edusrcActionLabel(action) + '失败：' + msg, 'error');
        } else if (action === 'login') {
            appendEdusrcLog('ok', '自动登录完成，登录 Cookie 已加密保存');
            repToast('eduSRC 自动登录成功', 'success');
        } else if (action === 'preview') {
            const intercepted = !!result.intercepted;
            appendEdusrcLog(intercepted ? 'ok' : 'warn',
                '演练预览' + (intercepted ? '完成（已拦截提交请求，未真实提交）' : '结束') + (result.message ? '：' + result.message : ''));
            const summary = edusrcFormSummaryText(result.fields);
            if (summary) appendEdusrcLog('info', summary);
            repToast(intercepted ? '演练预览完成（已拦截 POST，未真实提交）' : '演练预览结束', intercepted ? 'success' : 'warn');
        } else if (action === 'submit') {
            const success = !!result.success;
            appendEdusrcLog(success ? 'ok' : 'error',
                '真实提交' + (success ? '成功' : '失败') + (result.message ? '：' + result.message : ''));
            const summary = edusrcFormSummaryText(result.fields);
            if (summary) appendEdusrcLog('info', summary);
            repToast(success ? 'eduSRC 真实提交成功' : ('eduSRC 真实提交失败：' + (result.message || '未知原因')), success ? 'success' : 'error');
        } else {
            appendEdusrcLog('info', '任务完成');
        }
        updateEdusrcButtons();
        setTimeout(function () {
            if (!edusrcState.open) return;
            refreshEdusrcStatus();
            edusrcRefreshSubmissions();
        }, 600);
    }

    // ---------- eduSRC 状态与账号 ----------

    function setEdusrcAccountStatusHtml(html) {
        const el = repByEl('edusrc-account-status');
        if (el) el.innerHTML = html;
    }

    async function refreshEdusrcStatus() {
        const res = await repRequest('/api/edusrc/status');
        if (!res.ok) {
            if (res.status !== 401 && !edusrcState.status) {
                setEdusrcAccountStatusHtml('<span class="rep-badge rep-badge-failed">' + repEsc(res.error || '状态获取失败') + '</span>');
            }
            return;
        }
        applyEdusrcStatus(res.data || {});
    }

    function applyEdusrcStatus(view) {
        edusrcState.status = view;
        edusrcState.hasCookies = !!view.has_cookies;
        const browser = view.browser || {};
        if (Number(browser.viewport_width) > 0) edusrcState.vw = Number(browser.viewport_width);
        if (Number(browser.viewport_height) > 0) edusrcState.vh = Number(browser.viewport_height);
        edusrcState.busy = !!browser.action_running;
        edusrcState.action = browser.action || '';

        if (view.bound && view.username) {
            const userEl = repByEl('edusrc-username');
            if (userEl && !userEl.value) userEl.value = view.username;
        }
        renderEdusrcAccountStatus(view);
        if (!browser.browser_open) setEdusrcFrameVisible(false);
        const ph = repByEl('edusrc-browser-placeholder');
        if (ph && !edusrcState.frameVisible) {
            ph.innerHTML = browser.browser_open
                ? '浏览器已启动，等待实时画面…'
                : '点击「自动登录」后将在此显示 eduSRC 页面实时画面。<br>也可以直接在画面上点击、滚动、输入文字来接管浏览器操作。';
        }
        updateEdusrcButtons();
    }

    function renderEdusrcAccountStatus(view) {
        const chips = [];
        const browser = view.browser || {};
        if (view.bound) {
            chips.push('<span class="rep-badge rep-badge-ready" title="eduSRC 账号：' + repAttr(view.username || '') + '">已绑定账号：' + repEsc(view.username || '-') + '</span>');
            chips.push(view.has_password
                ? '<span class="rep-badge rep-badge-ready">密码已保存</span>'
                : '<span class="rep-badge rep-badge-draft">未保存密码</span>');
            chips.push(view.has_cookies
                ? '<span class="rep-badge rep-badge-ready">已保存登录会话</span>'
                : '<span class="rep-badge rep-badge-draft">尚未登录</span>');
            if (view.last_login_at) {
                chips.push('<span class="rep-badge ' + (view.last_login_ok ? 'rep-badge-ready' : 'rep-badge-failed') + '">上次登录' + (view.last_login_ok ? '成功' : '失败') + '：' + repEsc(repFormatTime(view.last_login_at)) + '</span>');
            }
            if (view.last_error) {
                chips.push('<span class="rep-badge rep-badge-failed" title="' + repAttr(view.last_error) + '">最近错误：' + repEsc(String(view.last_error).slice(0, 40)) + '</span>');
            }
        } else {
            chips.push('<span class="rep-badge rep-badge-draft">未绑定账号</span>');
        }
        if (browser.browser_open) {
            chips.push('<span class="rep-badge rep-badge-accent">浏览器已打开' + (browser.headless ? '（无头）' : '') + '</span>');
        } else if (browser.browser_available) {
            chips.push('<span class="rep-badge rep-badge-neutral">浏览器未启动</span>');
        } else {
            chips.push('<span class="rep-badge rep-badge-failed">未找到可用浏览器（Chrome / Edge）</span>');
        }
        if (browser.action_running) {
            chips.push('<span class="rep-badge rep-badge-generating">执行中：' + repEsc(edusrcActionLabel(browser.action)) + '</span>');
        }
        if (browser.last_error) {
            chips.push('<span class="rep-badge rep-badge-failed" title="' + repAttr(browser.last_error) + '">浏览器错误：' + repEsc(String(browser.last_error).slice(0, 42)) + '</span>');
        }
        setEdusrcAccountStatusHtml(chips.join(''));
    }

    function setBtnDisabled(id, disabled) {
        const el = repByEl(id);
        if (!el) return;
        el.disabled = !!disabled;
    }

    function updateEdusrcButtons() {
        const st = edusrcState;
        const view = st.status || {};
        const browser = view.browser || {};
        const busy = !!st.busy || !!browser.action_running;
        const hasCookies = !!st.hasCookies || !!view.has_cookies;
        setBtnDisabled('edusrc-login-btn', busy || !view.bound || !view.has_password);
        setBtnDisabled('edusrc-stop-btn', !(busy || browser.browser_open));
        setBtnDisabled('edusrc-preview-btn', busy || !hasCookies);
        setBtnDisabled('edusrc-submit-btn', busy || !hasCookies);
    }

    function setSelectValue(id, value) {
        const sel = repByEl(id);
        if (!sel || value == null) return;
        const v = String(value);
        const found = Array.from(sel.options || []).some(function (o) { return o.value === v; });
        if (found) sel.value = v;
    }

    function fillSelectOptions(id, options, preferred, fallbackValue) {
        const sel = repByEl(id);
        if (!sel || !Array.isArray(options)) return;
        const prev = sel.value;
        sel.innerHTML = options.map(function (o) {
            return '<option value="' + repAttr(o.value) + '">' + repEsc(o.label || o.value) + '</option>';
        }).join('');
        const has = function (v) { return !!v && options.some(function (o) { return o.value === v; }); };
        if (has(prev)) sel.value = prev;
        else if (has(preferred)) sel.value = preferred;
        else if (has(fallbackValue)) sel.value = fallbackValue;
        else if (options.length) sel.value = options[0].value;
    }

    async function loadEdusrcMeta() {
        if (edusrcState.metaLoaded && edusrcState.meta) {
            populateEdusrcMetaSelects();
            return true;
        }
        if (edusrcState.metaPromise) return edusrcState.metaPromise;
        edusrcState.metaPromise = (async function () {
            const res = await repRequest('/api/edusrc/meta');
            edusrcState.metaPromise = null;
            if (!res.ok) {
                appendEdusrcLog('error', '加载 eduSRC 元数据失败：' + res.error);
                return false;
            }
            edusrcState.meta = res.data || {};
            edusrcState.metaLoaded = true;
            populateEdusrcMetaSelects();
            return true;
        })();
        return edusrcState.metaPromise;
    }

    function populateEdusrcMetaSelects() {
        const meta = edusrcState.meta;
        if (!meta) return;
        fillSelectOptions('edusrc-category', meta.categories, '13');
        fillSelectOptions('edusrc-level', meta.levels, 'medium');
        fillSelectOptions('edusrc-network', meta.networks, 'internet', 'internet');
        const titleEl = repByEl('edusrc-title');
        if (titleEl && Number(meta.title_max_length) > 0) {
            titleEl.setAttribute('maxlength', String(Number(meta.title_max_length)));
        }
    }

    async function edusrcSaveAccount() {
        if (typeof requirePermission === 'function' && !requirePermission('report:submit')) return;
        const userEl = repByEl('edusrc-username');
        const passEl = repByEl('edusrc-password');
        const username = userEl ? repTrim(userEl.value) : '';
        const password = passEl ? passEl.value : '';
        if (!username) {
            repToast('请输入 eduSRC 账号（邮箱）', 'warn');
            if (userEl) userEl.focus();
            return;
        }
        const view = edusrcState.status || {};
        const canReusePassword = !password && view.bound && view.username === username && view.has_password;
        if (!password && !canReusePassword) {
            repToast('请输入 eduSRC 密码', 'warn');
            if (passEl) passEl.focus();
            return;
        }
        const res = await repRequest('/api/edusrc/account', {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: username, password: password }),
        });
        if (!res.ok) {
            repToast(res.error || '保存 eduSRC 账号失败', 'error');
            return;
        }
        if (passEl) passEl.value = '';
        applyEdusrcStatus(res.data || {});
        appendEdusrcLog('ok', 'eduSRC 账号已保存（密码加密存储）');
        repToast('eduSRC 账号已保存', 'success');
    }

    async function edusrcLogin() {
        if (typeof requirePermission === 'function' && !requirePermission('report:submit')) return;
        const res = await repRequest('/api/edusrc/login', { method: 'POST' });
        if (!res.ok) {
            repToast(res.error || '启动自动登录失败', 'error');
            return;
        }
        edusrcState.busy = true;
        edusrcState.action = 'login';
        updateEdusrcButtons();
        appendEdusrcLog('info', '已启动自动登录：正在打开登录页并自动绕过滑块…');
        repToast('已开始自动登录，请在左侧实时画面查看', 'success');
        refreshEdusrcStatus();
    }

    async function edusrcClearSession() {
        if (typeof requirePermission === 'function' && !requirePermission('report:submit')) return;
        if (!window.confirm('确定清除已保存的 eduSRC 登录会话（Cookie）吗？清除后需要重新自动登录。')) return;
        const res = await repRequest('/api/edusrc/session/clear', { method: 'POST' });
        if (!res.ok) {
            repToast(res.error || '清除会话失败', 'error');
            return;
        }
        applyEdusrcStatus(res.data || {});
        appendEdusrcLog('warn', '已清除 eduSRC 登录会话');
        repToast('已清除已保存的登录会话', 'success');
    }

    async function edusrcStopAction() {
        if (typeof requirePermission === 'function' && !requirePermission('report:submit')) return;
        if (!window.confirm('确定停止当前 eduSRC 自动化任务并关闭浏览器吗？')) return;
        const res = await repRequest('/api/edusrc/stop', { method: 'POST' });
        if (!res.ok) {
            repToast(res.error || '停止失败', 'error');
            return;
        }
        edusrcState.busy = false;
        edusrcState.action = '';
        setEdusrcFrameVisible(false);
        appendEdusrcLog('warn', '已停止当前自动化任务并关闭浏览器');
        repToast('已停止当前任务', 'success');
        refreshEdusrcStatus();
    }

    // ---------- eduSRC 报告选择与预填 ----------

    async function edusrcRefreshReports(presetReportId) {
        const select = repByEl('edusrc-report-select');
        if (!select) return;
        const res = await repRequest('/api/reports?page_size=100&status=ready');
        if (!res.ok) {
            appendEdusrcLog('warn', '加载报告列表失败：' + res.error);
            return;
        }
        const reports = Array.isArray(res.data.reports) ? res.data.reports : [];
        edusrcState.reports = reports;
        const prev = repTrim(presetReportId) || select.value || '';
        const options = ['<option value="">请选择一份已完成的报告…</option>'];
        reports.forEach(function (r) {
            let label = (r.title || '未命名报告') + ' · ' + r.id;
            if (r.vulnerability_title) label += ' · ' + r.vulnerability_title;
            options.push('<option value="' + repAttr(r.id) + '">' + repEsc(label) + '</option>');
        });
        select.innerHTML = options.join('');
        const exists = !!prev && reports.some(function (r) { return r.id === prev; });
        if (exists) {
            select.value = prev;
            if (repTrim(presetReportId)) edusrcLoadPrefill();
        } else if (repTrim(presetReportId)) {
            appendEdusrcLog('warn', '未找到该报告（可能仍在生成或尚未完成），请等待报告完成后再试');
            repToast('所选报告尚未完成或不存在，无法预填', 'warn');
        }
    }

    function edusrcOnReportSelectChange() {
        const select = repByEl('edusrc-report-select');
        const notes = repByEl('edusrc-prefill-notes');
        if (notes) notes.innerHTML = '';
        const id = select ? select.value : '';
        if (id) appendEdusrcLog('info', '已选择报告 ' + id + '，点击「载入报告预填」自动填充表单');
    }

    async function edusrcLoadPrefill() {
        if (typeof requirePermission === 'function' && !requirePermission('report:submit')) return;
        const select = repByEl('edusrc-report-select');
        const reportId = select ? select.value : '';
        if (!reportId) {
            repToast('请先选择一份报告', 'warn');
            return;
        }
        const metaOk = await loadEdusrcMeta();
        if (!metaOk) {
            repToast('eduSRC 元数据加载失败，请稍后重试', 'error');
            return;
        }
        const res = await repRequest('/api/edusrc/prefill?report_id=' + encodeURIComponent(reportId));
        if (!res.ok) {
            repToast(res.error || '载入预填失败', 'error');
            appendEdusrcLog('error', '载入预填失败：' + res.error);
            return;
        }
        const d = res.data || {};
        repSetVal('edusrc-title', d.title || '');
        setSelectValue('edusrc-category', d.category || '');
        setSelectValue('edusrc-level', d.level || 'medium');
        setSelectValue('edusrc-network', 'internet');
        repSetVal('edusrc-url-text', d.url_text || '');
        repSetVal('edusrc-content', d.content || '');
        repSetVal('edusrc-firm', '');
        repSetVal('edusrc-firm-id', '');
        repSetVal('edusrc-company', '');
        repSetVal('edusrc-company-id', '');
        hideLookup('edusrc-firm-results');
        hideLookup('edusrc-company-results');

        const credChk = repByEl('edusrc-credentials');
        const hasCred = !!d.credentials || !!d.username || !!d.password;
        if (credChk) credChk.checked = hasCred;
        repSetVal('edusrc-cred-username', d.username || '');
        repSetVal('edusrc-cred-password', d.password || '');
        edusrcOnCredentialsToggle();

        const attSel = repByEl('edusrc-attachment');
        const atts = Array.isArray(d.attachments) ? d.attachments : [];
        const attOptions = [];
        if (!atts.length) {
            attOptions.push('<option value="">（关联报告暂无 .txt/.py 附件）</option>');
        } else {
            attOptions.push('<option value="">（不选择附件）</option>');
            atts.forEach(function (a) {
                attOptions.push('<option value="' + repAttr(a.id) + '">' + repEsc(a.filename || 'attachment') + '（' + repEsc(repFormatSize(a.size_bytes)) + '）</option>');
            });
        }
        if (attSel) attSel.innerHTML = attOptions.join('');
        if (attSel && d.default_attachment_id && atts.some(function (a) { return a.id === d.default_attachment_id; })) {
            attSel.value = d.default_attachment_id;
        }
        const skipAttach = repByEl('edusrc-skip-attach');
        if (skipAttach) skipAttach.checked = !atts.length;
        const skipImages = repByEl('edusrc-skip-images');
        if (skipImages) skipImages.checked = false;

        const images = Array.isArray(d.images) ? d.images : [];
        const imgsEl = repByEl('edusrc-images-list');
        if (imgsEl) {
            if (images.length) {
                imgsEl.innerHTML = images.map(function (img) {
                    return '<span class="edusrc-image-chip" title="' + repAttr(img.ref || '') + '">' + repEsc(img.filename || img.ref || 'image') + '（' + repEsc(repFormatSize(img.size)) + '）</span>';
                }).join('');
            } else {
                imgsEl.innerHTML = '';
            }
        }

        const notes = Array.isArray(d.notes) ? d.notes : [];
        const notesEl = repByEl('edusrc-prefill-notes');
        if (notesEl) {
            notesEl.innerHTML = notes.map(function (n) { return '<div>• ' + repEsc(n) + '</div>'; }).join('');
        }
        appendEdusrcLog('ok', '已载入报告预填：' + (d.title || reportId) +
            (images.length ? '（' + images.length + ' 张图片待上传）' : '') +
            (atts.length ? '（' + atts.length + ' 个可用附件）' : ''));
        repToast('已载入报告预填内容', 'success');
    }

    function edusrcOnCredentialsToggle() {
        const chk = repByEl('edusrc-credentials');
        const fields = repByEl('edusrc-cred-fields');
        if (fields) fields.hidden = !(chk && chk.checked);
    }

    // ---------- eduSRC 厂商/公司查找 ----------

    function hideLookup(id) {
        const el = repByEl(id);
        if (el) el.innerHTML = '';
    }

    function edusrcOnLookupInput(kind) {
        const isFirm = kind === 'firm';
        const input = repByEl(isFirm ? 'edusrc-firm' : 'edusrc-company');
        const idEl = repByEl(isFirm ? 'edusrc-firm-id' : 'edusrc-company-id');
        const resultsEl = repByEl(isFirm ? 'edusrc-firm-results' : 'edusrc-company-results');
        if (idEl) idEl.value = '';
        const q = input ? repTrim(input.value) : '';
        const timerKey = isFirm ? 'firmTimer' : 'companyTimer';
        if (edusrcState[timerKey]) {
            clearTimeout(edusrcState[timerKey]);
            edusrcState[timerKey] = null;
        }
        if (q.length < 2) {
            hideLookup(isFirm ? 'edusrc-firm-results' : 'edusrc-company-results');
            return;
        }
        edusrcState[timerKey] = setTimeout(function () {
            edusrcState[timerKey] = null;
            edusrcLookup(kind, q);
        }, 350);
    }

    async function edusrcLookup(kind, q) {
        const isFirm = kind === 'firm';
        const input = repByEl(isFirm ? 'edusrc-firm' : 'edusrc-company');
        const resultsEl = repByEl(isFirm ? 'edusrc-firm-results' : 'edusrc-company-results');
        if (!resultsEl) return;
        resultsEl.innerHTML = '<div class="edusrc-lookup-item"><span>搜索中…</span></div>';
        const res = await repRequest('/api/edusrc/lookup?type=' + encodeURIComponent(kind) + '&q=' + encodeURIComponent(q));
        if (!input || repTrim(input.value) !== q) return;
        if (!res.ok) {
            resultsEl.innerHTML = '<div class="edusrc-lookup-item"><span>' + repEsc(res.error || '搜索失败') + '</span></div>';
            return;
        }
        const items = Array.isArray(res.data.results) ? res.data.results : [];
        edusrcState[isFirm ? 'firmResults' : 'companyResults'] = items;
        if (res.data.hint && !items.length) {
            resultsEl.innerHTML = '<div class="edusrc-lookup-item"><span>' + repEsc(res.data.hint) + '</span></div>';
            return;
        }
        if (!items.length) {
            resultsEl.innerHTML = '<div class="edusrc-lookup-item"><span>无匹配结果，请更换关键词</span></div>';
            return;
        }
        resultsEl.innerHTML = items.map(function (it, i) {
            return '<div class="edusrc-lookup-item" role="option" data-edusrc-lookup="' + repAttr(kind) + '" data-edusrc-index="' + i + '"><span>' + repEsc(it.text || it.id || '') + '</span></div>';
        }).join('');
    }

    function edusrcPickLookup(kind, index) {
        const isFirm = kind === 'firm';
        const items = edusrcState[isFirm ? 'firmResults' : 'companyResults'];
        const item = items && items[index];
        if (!item) return;
        repSetVal(isFirm ? 'edusrc-firm' : 'edusrc-company', item.text || '');
        repSetVal(isFirm ? 'edusrc-firm-id' : 'edusrc-company-id', String(item.id || ''));
        hideLookup(isFirm ? 'edusrc-firm-results' : 'edusrc-company-results');
        appendEdusrcLog('info', (isFirm ? '已选择所属单位：' : '已选择厂商：') + (item.text || item.id || ''));
    }

    // ---------- eduSRC 浏览器画面交互 ----------

    function edusrcFramePoint(ev) {
        const img = repByEl('edusrc-browser-frame');
        if (!img) return null;
        const rect = img.getBoundingClientRect();
        if (!rect.width || !rect.height) return null;
        const vw = edusrcState.vw || 1440;
        const vh = edusrcState.vh || 1000;
        let x = ((ev.clientX - rect.left) / rect.width) * vw;
        let y = ((ev.clientY - rect.top) / rect.height) * vh;
        x = Math.min(Math.max(x, 0), vw);
        y = Math.min(Math.max(y, 0), vh);
        return { x: Math.round(x * 100) / 100, y: Math.round(y * 100) / 100 };
    }

    async function edusrcSendInput(payload, quiet) {
        try {
            const resp = await apiFetch('/api/edusrc/input', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
            });
            if (!resp.ok && !quiet) {
                let data = null;
                try { data = await resp.json(); } catch (_) { data = null; }
                if (data && data.error) appendEdusrcLog('warn', '输入未生效：' + data.error);
            }
        } catch (_) { /* 忽略瞬时网络错误 */ }
    }

    function edusrcSendText() {
        if (typeof requirePermission === 'function' && !requirePermission('report:submit')) return;
        const input = repByEl('edusrc-text-input');
        const text = input ? input.value : '';
        if (!text) {
            repToast('请输入要发送到浏览器的文字', 'warn');
            if (input) input.focus();
            return;
        }
        if (text.length > 4000) {
            repToast('单次输入的文本不能超过 4000 字符', 'warn');
            return;
        }
        edusrcSendInput({ type: 'text', text: text }, false);
        if (input) input.value = '';
    }

    function ensureEdusrcBindings() {
        if (edusrcState.bound) return;
        edusrcState.bound = true;
        const frame = repByEl('edusrc-browser-frame');
        if (frame) {
            frame.addEventListener('click', function (ev) {
                const p = edusrcFramePoint(ev);
                if (!p) return;
                try { frame.focus({ preventScroll: true }); } catch (_) { /* ignore */ }
                edusrcSendInput({ type: 'click', x: p.x, y: p.y }, false);
            });
            frame.addEventListener('mousemove', function (ev) {
                const now = Date.now();
                if (now - edusrcState.moveLast < 120) return;
                edusrcState.moveLast = now;
                const p = edusrcFramePoint(ev);
                if (!p) return;
                edusrcSendInput({ type: 'move', x: p.x, y: p.y }, true);
            });
            frame.addEventListener('wheel', function (ev) {
                ev.preventDefault();
                const p = edusrcFramePoint(ev);
                if (!p) return;
                let dy = Number(ev.deltaY) || 0;
                if (ev.deltaMode === 1) dy *= 40;
                else if (ev.deltaMode === 2) dy *= 600;
                if (!dy) return;
                dy = Math.max(-2000, Math.min(2000, dy));
                edusrcSendInput({ type: 'scroll', x: p.x, y: p.y, delta_y: dy }, true);
            }, { passive: false });
            frame.addEventListener('keydown', function (ev) {
                if (ev.isComposing) return;
                const special = ['Enter', 'Backspace', 'Tab', 'Escape', 'ArrowLeft', 'ArrowUp', 'ArrowRight', 'ArrowDown', 'Delete', 'Home', 'End'];
                if (special.indexOf(ev.key) >= 0) {
                    ev.preventDefault();
                    edusrcSendInput({ type: 'key', key: ev.key }, false);
                    return;
                }
                const ctrl = ev.ctrlKey || ev.metaKey || ev.altKey;
                if (ev.key === ' ') {
                    ev.preventDefault();
                    edusrcSendInput({ type: 'text', text: ' ' }, false);
                    return;
                }
                if (!ctrl && ev.key && ev.key.length === 1) {
                    ev.preventDefault();
                    edusrcSendInput({ type: 'text', text: ev.key }, false);
                }
            });
        }
        const firm = repByEl('edusrc-firm');
        if (firm) firm.addEventListener('input', function () { edusrcOnLookupInput('firm'); });
        const company = repByEl('edusrc-company');
        if (company) company.addEventListener('input', function () { edusrcOnLookupInput('company'); });
        document.addEventListener('click', function (ev) {
            const target = ev.target;
            if (target && target.closest) {
                const pick = target.closest('[data-edusrc-lookup]');
                if (pick) {
                    const kind = pick.getAttribute('data-edusrc-lookup');
                    const idx = parseInt(pick.getAttribute('data-edusrc-index'), 10);
                    if ((kind === 'firm' || kind === 'company') && Number.isFinite(idx)) edusrcPickLookup(kind, idx);
                    return;
                }
                const shotBtn = target.closest('[data-edusrc-shot]');
                if (shotBtn) {
                    viewEdusrcScreenshot(shotBtn.getAttribute('data-edusrc-shot'));
                    return;
                }
                if (!target.closest('.edusrc-lookup-wrap')) {
                    hideLookup('edusrc-firm-results');
                    hideLookup('edusrc-company-results');
                }
            }
        });
    }

    // ---------- eduSRC 演练 / 提交 ----------

    function collectEdusrcPayload(mode, confirm) {
        const v = function (id) { const el = repByEl(id); return el ? String(el.value == null ? '' : el.value) : ''; };
        const checked = function (id) { const el = repByEl(id); return !!(el && el.checked); };
        const reportId = v('edusrc-report-select');
        const creds = checked('edusrc-credentials');
        const attachmentId = v('edusrc-attachment');
        const skipAttach = checked('edusrc-skip-attach') || !attachmentId;
        return {
            mode: mode,
            confirm: !!confirm,
            report_id: reportId,
            title: repTrim(v('edusrc-title')),
            category: repTrim(v('edusrc-category')),
            level: repTrim(v('edusrc-level')),
            firm_id: repTrim(v('edusrc-firm-id')),
            firm_name: repTrim(v('edusrc-firm')),
            company_id: repTrim(v('edusrc-company-id')),
            company_name: repTrim(v('edusrc-company')),
            network: repTrim(v('edusrc-network')) || 'internet',
            credentials: creds,
            username: creds ? repTrim(v('edusrc-cred-username')) : '',
            password: creds ? v('edusrc-cred-password') : '',
            url_text: v('edusrc-url-text'),
            content: v('edusrc-content'),
            attachment_id: skipAttach ? '' : attachmentId,
            skip_attachment: skipAttach,
            skip_images: checked('edusrc-skip-images'),
        };
    }

    function validateEdusrcPayload(payload) {
        if (!payload.title) return '请填写标题';
        if (repRuneLen(payload.title) > 256) return '标题不能超过 256 个字符';
        if (!payload.category) return '请选择漏洞分类';
        if (!payload.level) return '请选择危害等级';
        if (!/^\d{1,16}$/.test(payload.firm_id)) return '请通过搜索并选择所属单位 / 厂商（不能直接手填）';
        if (payload.company_id && !/^\d{1,16}$/.test(payload.company_id)) return '厂商 / 公司选择无效，请重新搜索选择';
        if (payload.credentials) {
            if (!payload.username || !payload.password) return '已勾选需要账号密码，请填写受影响系统的账号和密码';
            if (repRuneLen(payload.username) > 64 || repRuneLen(payload.password) > 64) return '账号或密码不能超过 64 个字符';
        }
        if (!repTrim(payload.content)) return '报告正文不能为空';
        return '';
    }

    function edusrcRunPreview() {
        return edusrcRunAction('preview');
    }

    async function edusrcRunSubmit() {
        if (typeof requirePermission === 'function' && !requirePermission('report:submit')) return;
        const confirmChk = repByEl('edusrc-confirm-submit');
        if (!confirmChk || !confirmChk.checked) {
            repToast('请先勾选「我已核对无误，允许真实提交到 eduSRC」', 'warn');
            return;
        }
        const payload = collectEdusrcPayload('submit', true);
        const err = validateEdusrcPayload(payload);
        if (err) {
            repToast(err, 'warn');
            return;
        }
        if (!window.confirm('确定要真实提交到 eduSRC 吗？\n\n标题：' + payload.title + '\n\n提交后会在 eduSRC 生成正式的漏洞报告记录，请确认已通过「演练预览」核对。')) {
            return;
        }
        await edusrcRunAction('submit', payload);
    }

    async function edusrcRunAction(mode, presetPayload) {
        if (edusrcState.submitInFlight) return;
        const payload = presetPayload || collectEdusrcPayload(mode, mode === 'submit');
        const err = validateEdusrcPayload(payload);
        if (err) {
            repToast(err, 'warn');
            return;
        }
        const view = edusrcState.status || {};
        if (!edusrcState.hasCookies && !view.has_cookies) {
            repToast('尚未登录 eduSRC，请先点击「自动登录（绕过滑块）」', 'warn');
            return;
        }
        edusrcState.submitInFlight = true;
        try {
            const url = mode === 'preview' ? '/api/edusrc/preview' : '/api/edusrc/submit';
            const res = await repRequest(url, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
            });
            if (!res.ok) {
                repToast(res.error || '启动失败', 'error');
                appendEdusrcLog('error', (mode === 'preview' ? '演练预览' : '真实提交') + '启动失败：' + (res.error || ''));
                if (res.status === 400 && /尚未登录/.test(res.error || '')) {
                    edusrcState.hasCookies = false;
                    updateEdusrcButtons();
                }
                return;
            }
            const data = res.data || {};
            edusrcState.busy = true;
            edusrcState.action = mode;
            updateEdusrcButtons();
            let startText = '已启动' + (mode === 'preview' ? '演练预览（不会真实提交）' : '真实提交');
            if (data.images_count) startText += '：将自动上传 ' + data.images_count + ' 张图片';
            if (data.attachment) startText += '、附件「' + data.attachment + '」';
            startText += '并填写表单';
            appendEdusrcLog('info', startText);
            repToast(mode === 'preview' ? '已开始演练预览，请在左侧画面查看' : '已开始真实提交，请在左侧画面查看', 'success');
            setTimeout(function () {
                if (edusrcState.open) edusrcRefreshSubmissions();
            }, 1500);
        } finally {
            edusrcState.submitInFlight = false;
        }
    }

    // ---------- eduSRC 提交记录与截图 ----------

    async function edusrcRefreshSubmissions() {
        const listEl = repByEl('edusrc-submissions-list');
        if (!listEl) return;
        const res = await repRequest('/api/edusrc/submissions?limit=20');
        if (!res.ok) {
            listEl.innerHTML = '<div class="form-hint">' + repEsc(res.error || '加载提交记录失败') + '</div>';
            return;
        }
        const items = Array.isArray(res.data.submissions) ? res.data.submissions : [];
        edusrcState.submissions = items;
        if (!items.length) {
            listEl.innerHTML = '<div class="form-hint">暂无记录</div>';
            return;
        }
        listEl.innerHTML = items.map(function (s) {
            const status = String(s.status || '');
            const isSubmit = s.mode === 'submit';
            let badgeCls = 'rep-badge-failed';
            let statusLabel = isSubmit ? '提交失败' : '演练失败';
            if (status === 'success') {
                badgeCls = 'rep-badge-ready';
                statusLabel = isSubmit ? '提交成功' : '演练完成';
            } else if (status === 'running') {
                badgeCls = 'rep-badge-generating';
                statusLabel = '执行中';
            }
            const modeLabel = isSubmit ? '真实提交' : '演练预览';
            const shot = s.screenshot_path
                ? '<button type="button" data-edusrc-shot="' + repAttr(s.id) + '">查看截图</button>'
                : '';
            return '<div class="edusrc-submission-item">' +
                '<span class="rep-badge ' + badgeCls + '">' + repEsc(statusLabel) + '</span>' +
                '<span class="rep-badge rep-badge-neutral">' + repEsc(modeLabel) + '</span>' +
                '<span class="sub-title" title="' + repAttr(s.title || '') + '">' + repEsc(s.title || '（无标题）') + '</span>' +
                '<span>' + repEsc(repFormatTime(s.created_at)) + '</span>' +
                shot +
            '</div>';
        }).join('');
    }

    function revokeEdusrcScreenshotUrl() {
        if (edusrcState.screenshotUrl) {
            try { URL.revokeObjectURL(edusrcState.screenshotUrl); } catch (_) { /* ignore */ }
            edusrcState.screenshotUrl = '';
        }
    }

    async function viewEdusrcScreenshot(id) {
        if (!id) return;
        try {
            const resp = await apiFetch('/api/edusrc/submissions/' + encodeURIComponent(id) + '/screenshot');
            if (!resp.ok) {
                let message = '截图不存在';
                try {
                    const data = await resp.json();
                    if (data && data.error) message = data.error;
                } catch (_) { /* ignore */ }
                repToast(message, 'error');
                return;
            }
            const blob = await resp.blob();
            revokeEdusrcScreenshotUrl();
            edusrcState.screenshotUrl = URL.createObjectURL(blob);
            const img = repByEl('report-screenshot-img');
            const titleEl = repByEl('report-screenshot-title');
            const item = edusrcState.submissions.find(function (s) { return s && s.id === id; });
            if (img) img.src = edusrcState.screenshotUrl;
            if (titleEl) titleEl.textContent = '提交截图' + (item && item.title ? ' · ' + item.title : '');
            repOpenModal('report-screenshot-modal');
        } catch (err) {
            repToast((err && err.message) || '加载截图失败', 'error');
        }
    }

    function closeReportScreenshotModal() {
        repCloseModal('report-screenshot-modal');
        const img = repByEl('report-screenshot-img');
        if (img) img.removeAttribute('src');
        revokeEdusrcScreenshotUrl();
    }

    // ---------- 导出全局处理函数（供 index.html 内联事件调用） ----------

    window.initReportsPage = initReportsPage;
    window.cleanupReportsPage = cleanupReportsPage;
    window.refreshReports = refreshReports;
    window.applyReportsFilters = applyReportsFilters;
    window.resetReportsFilters = resetReportsFilters;
    window.filterReportsByStatus = filterReportsByStatus;
    window.reportsGoPage = reportsGoPage;

    window.openReportGenerateModal = openReportGenerateModal;
    window.closeReportGenerateModal = closeReportGenerateModal;
    window.searchGenerateVulnerabilities = searchGenerateVulnerabilities;
    window.submitReportGenerate = submitReportGenerate;
    window.openReportCreateModal = openReportCreateModal;
    window.closeReportCreateModal = closeReportCreateModal;
    window.submitReportCreate = submitReportCreate;

    window.openReportEditor = openReportEditor;
    window.closeReportEditor = closeReportEditor;
    window.switchReportEditorTab = switchReportEditorTab;
    window.saveReportEditor = saveReportEditor;
    window.cancelReportGeneration = cancelReportGeneration;
    window.deleteReportFromEditor = deleteReportFromEditor;
    window.downloadCurrentReport = downloadCurrentReport;
    window.uploadReportAttachmentFromEditor = uploadReportAttachmentFromEditor;

    window.openEdusrcWorkbench = openEdusrcWorkbench;
    window.closeEdusrcWorkbench = closeEdusrcWorkbench;
    window.openEdusrcWorkbenchFromEditor = openEdusrcWorkbenchFromEditor;
    window.closeReportScreenshotModal = closeReportScreenshotModal;
    window.edusrcOnReportSelectChange = edusrcOnReportSelectChange;
    window.edusrcLoadPrefill = edusrcLoadPrefill;
    window.edusrcRefreshSubmissions = edusrcRefreshSubmissions;
    window.edusrcSaveAccount = edusrcSaveAccount;
    window.edusrcLogin = edusrcLogin;
    window.edusrcClearSession = edusrcClearSession;
    window.edusrcStopAction = edusrcStopAction;
    window.edusrcOnCredentialsToggle = edusrcOnCredentialsToggle;
    window.edusrcSendText = edusrcSendText;
    window.edusrcRunPreview = edusrcRunPreview;
    window.edusrcRunSubmit = edusrcRunSubmit;
})();
