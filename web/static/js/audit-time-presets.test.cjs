const assert = require('node:assert/strict');
const fs = require('node:fs');
const test = require('node:test');
const vm = require('node:vm');

test('audit presets preserve seconds and milliseconds through the picker and request', () => {
    const now = new Date('2026-06-16T17:02:45.678Z');
    class FixedDate extends Date {
        constructor(...args) { super(...(args.length ? args : [now.getTime()])); }
    }
    const fields = {};
    for (const name of ['since', 'until']) {
        fields['audit-filter-' + name + '-field'] = {
            dataset: {},
            querySelector() { return { addEventListener() {} }; },
        };
    }
    const ctx = vm.createContext({
        Date: FixedDate, URLSearchParams, window: {},
        document: { addEventListener() {}, getElementById: id => fields[id] || null },
    });
    for (const file of ['audit-datetime-picker.js', 'audit.js']) {
        vm.runInContext(fs.readFileSync('web/static/js/' + file, 'utf8'), ctx);
    }
    ctx.filterAuditLogs = () => {};
    const picker = ctx.window.AuditDatetimePicker;
    picker.init();
    for (const [preset, minutes] of Object.entries({ '15m': 15, '1h': 60, '24h': 1440, '7d': 10080, today: 0 })) {
        ctx.applyAuditTimePreset(preset);
        const since = minutes ? new Date(now - minutes * 60000) : new Date(now).setHours(0, 0, 0, 0);
        for (const exporting of [false, true]) {
            const q = new URLSearchParams(ctx.buildAuditQueryParams(exporting));
            assert.equal(q.get('since'), new Date(since).toISOString(), preset);
            assert.equal(q.get('until'), now.toISOString(), preset);
        }
    }
    picker.clearAll();
    assert.equal(picker.getValue('audit-filter-until'), '');
    const local = '2026-06-16T10:05';
    assert.equal(ctx.auditDatetimeLocalToRFC3339(local), new Date(local).toISOString());
});
