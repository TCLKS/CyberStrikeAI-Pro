const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, 'ip-allowlist.js'), 'utf8');
const template = fs.readFileSync(path.join(__dirname, '../../templates/index.html'), 'utf8');

function fixture() {
    const panel = template.slice(template.indexOf('id="settings-section-security"'), template.indexOf('id="settings-section-storage"'));
    const fields = {};
    for (const [, name] of panel.matchAll(/id="ip-allowlist-([a-z]+)"/g)) fields[name] = {};
    const calls = [];
    const state = {enabled:false, entries:[], revision:0, client_ip:'192.0.2.10'};
    const ctx = {
        authRoles: ['admin'], hasPermission: () => true, showNotification() {},
        window: {t: k => k, confirm: () => false},
        document: {getElementById: id => fields[id.replace('ip-allowlist-', '')]},
        apiFetch: async (url, opts) => {
            assert.equal(url, '/api/config/ip-allowlist');
            calls.push(opts);
            if (opts.method === 'PUT') {
                const {enabled,entries} = JSON.parse(opts.body);
                Object.assign(state, {enabled, entries, revision:state.revision + 1});
            }
            return {ok:true, json: async () => state};
        }
    };
    vm.runInNewContext(source, ctx);
    return {fields, calls, ctx, open:ctx.window.ipAllowlistPanel.open};
}

test('security card only loads for admins and clears secrets on leaving', async () => {
    const {fields, calls, ctx, open} = fixture();
    ctx.authRoles = ['viewer'];
    await open(true);
    assert.equal(fields.panel.hidden, true);
    assert.equal(calls.length, 0);
    ctx.authRoles = ['admin'];
    await open(true);
    fields.password.value = 'test-only';
    await open(false);
    assert.equal(fields.password.value, '');
    assert.equal(fields.current.textContent, '');
    assert.equal(fields.panel.hidden, true);
});

test('add the current IP once, validate, save a revision and confirm disabling', async () => {
    const {fields, calls, open} = fixture();
    await open(true);
    fields.enabled.checked = true;
    await fields.save.onclick();
    assert.equal(fields.error.textContent, 'ipAccess.invalid_entries');
    fields.add.onclick();
    fields.add.onclick();
    assert.equal(fields.entries.value, '192.0.2.10');
    fields.password.value = 'test-only';
    await fields.save.onclick();
    assert.deepEqual(JSON.parse(calls[1].body), {
        enabled:true, entries:['192.0.2.10'], password:'test-only', revision:0
    });
    assert.equal(fields.password.value, '');
    fields.enabled.checked = false;
    fields.password.value = 'test-only';
    await fields.save.onclick();
    assert.equal(calls.length, 2);
});

test('late or stale responses do not overwrite another session or policy', async () => {
    const {fields, ctx, open} = fixture();
    const pending = open(true);
    open(false);
    await pending;
    assert.equal(fields.current.textContent, '');
    await open(true);
    ctx.apiFetch = async () => ({ok:false, status:409, json:async () => ({error:'stale'})});
    fields.password.value = 'test-only';
    await fields.save.onclick();
    assert.equal(fields.error.textContent,'ipAccess.stale');
    assert.equal(fields.save.disabled,true);
    assert.equal(fields.password.value,'');
});

test('all locales include the same IP access messages', () => {
    const messages = ['zh-CN','en-US','ar-SA','ru-RU'].map(lang =>
        JSON.parse(fs.readFileSync(path.join(__dirname, '../i18n', lang+'.json'), 'utf8')).ipAccess);
    for (const dict of messages) {
        assert.deepEqual(Object.keys(dict).sort(),Object.keys(messages[0]).sort());
        for (const value of Object.values(dict)) assert.ok(value.trim());
    }
});
