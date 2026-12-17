// This card saves independently of the general configuration form.
window.ipAllowlistPanel = (() => {
    const el = name => document.getElementById('ip-allowlist-' + name);
    const t = key => window.t('ipAccess.' + key);
    const endpoint = '/api/config/ip-allowlist';
    const errors = new Set(['wrong_password', 'invalid_entries', 'stale', 'rate_limited', 'lockout']);
    const entries = () => el('entries').value.split(/[,，\s]+/).filter(Boolean);
    let policy = null;
    let generation = 0;

    function showError(message) {
        el('error').textContent = message;
        el('error').hidden = !message;
    }

    function busy(value) {
        for (const name of ['enabled', 'entries', 'add', 'password', 'save']) {
            el(name).disabled = value || !policy?.client_ip;
        }
        el('reload').disabled = value;
    }

    function open(visible) {
        generation++;
        policy = null;
        el('password').value = '';
        el('entries').value = '';
        el('current').textContent = '';
        el('enabled').checked = false;
        el('panel').hidden = !visible || !authRoles.includes('admin') || !hasPermission('config:write');
        if (!el('panel').hidden) return request();
    }

    async function request(payload) {
        const id = ++generation;
        busy(true);
        showError('');
        try {
            const response = await apiFetch(endpoint, payload ? {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            } : { cache: 'no-store' });
            const data = await response.json();
            if (id !== generation) return;
            if (!response.ok) {
                if (response.status === 409 || response.status === 403 && data.error !== 'wrong_password') policy = null;
                showError(t(errors.has(data.error) ? data.error : 'failed'));
                return;
            }
            policy = data;
            el('enabled').checked = data.enabled;
            el('entries').value = data.entries.join('\n');
            el('current').textContent = data.client_ip || '—';
            if (!data.client_ip) showError(t('proxy'));
            if (payload) showNotification(t('saved'), 'success');
        } catch {
            if (id === generation) showError(t('failed'));
        } finally {
            if (id === generation) busy(false);
        }
    }

    el('reload').onclick = () => open(true);
    el('add').onclick = () => {
        if (!policy?.client_ip) return;
        el('entries').value = [...new Set([...entries(), policy.client_ip])].join('\n');
        showError('');
    };
    el('save').onclick = () => {
        if (!policy?.client_ip) return;
        const enabled = el('enabled').checked;
        const list = entries();
        if ((enabled && !list.length) || list.length > 256) return showError(t('invalid_entries'));
        const password = el('password').value;
        el('password').value = '';
        if (!password) return showError(window.t('settingsSecurity.currentRequired'));
        if (policy.enabled && !enabled && !window.confirm(t('confirm_off'))) return;
        return request({enabled, entries: list, password, revision: policy.revision});
    };
    return { open };
})();
