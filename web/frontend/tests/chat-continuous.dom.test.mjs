// DOM integration checks for environments where a full browser cannot launch.
// The real Page, Composer, persistence hook, request hook and TurnBody are used.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { JSDOM } from 'jsdom';

let dir, dom, ui, root, requests = [], saved = false;
const messageChannels = [];
const NativeMessageChannel = globalThis.MessageChannel;
const frontend = fileURLToPath(new URL('..', import.meta.url));
const permissions = ['auth:self', 'chat:read', 'chat:write', 'agent:execute', 'tasks:read', 'tasks:write', 'project:read', 'roles:read', 'config:read'];
const session = { token: 'LOCAL-TEST-ONLY', expiresAt: '2099-01-01T00:00:00Z', user: { id: 'fixture', username: 'fixture' }, permissions, roles: [] };
const conv = { id: 'fixture', title: '本地测试', messages: [] };

before(async () => {
    dir = await mkdtemp(join(tmpdir(), 'csai-dom-'));
    dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>', { url: 'http://localhost/', pretendToBeVisual: true });
    for (const key of ['window', 'document', 'navigator', 'localStorage', 'HTMLElement', 'HTMLInputElement', 'HTMLTextAreaElement', 'Element', 'SVGElement', 'Node', 'Document', 'ShadowRoot', 'MutationObserver', 'CustomEvent', 'Event', 'MouseEvent']) {
        Object.defineProperty(globalThis, key, { value: dom.window[key], configurable: true, writable: true });
    }
    globalThis.MessageChannel = class extends NativeMessageChannel { constructor() { super(); messageChannels.push(this); } };
    globalThis.IS_REACT_ACT_ENVIRONMENT = true;
    globalThis.getComputedStyle = dom.window.getComputedStyle.bind(dom.window);
    globalThis.requestAnimationFrame = dom.window.requestAnimationFrame.bind(dom.window);
    globalThis.cancelAnimationFrame = dom.window.cancelAnimationFrame.bind(dom.window);
    globalThis.ResizeObserver = class { observe() {} unobserve() {} disconnect() {} };
    dom.window.ResizeObserver = globalThis.ResizeObserver;
    dom.window.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} });
    dom.window.HTMLElement.prototype.scrollTo = function () {};
    dom.window.HTMLElement.prototype.scrollIntoView = function () {};
    localStorage.setItem('cyberstrike-auth', JSON.stringify(session));
    localStorage.setItem('csai_lang', 'zh-CN');
    globalThis.fetch = async (url, options = {}) => {
        const path = new URL(url, 'http://localhost').pathname;
        if (path.startsWith('/static/i18n/')) {
            return new Response(await readFile(new URL(`../../static/i18n/${path.split('/').pop()}`, import.meta.url)), { headers: { 'Content-Type': 'application/json' } });
        }
        if (options.method === 'POST') {
            const body = JSON.parse(options.body);
            requests.push({ path, body });
            assert.equal(path, '/api/agent/stream');
            saved = true;
            const events = [
                { type: 'run_policy', data: { continuousRun: body.continuousRun } },
                { type: 'response', message: '最终结果：本地测试通过', data: { conversationId: 'fixture', finalizable: true } },
                { type: 'done', data: { conversationId: 'fixture' } }
            ];
            return new Response(events.map(event => `data: ${JSON.stringify(event)}\n\n`).join(''), { headers: { 'Content-Type': 'text/event-stream' } });
        }
        const results = {
            '/api/auth/validate': { ...session, expires_at: session.expiresAt },
            '/api/agent-loop/tasks': { tasks: [] },
            '/api/conversations': { conversations: [conv], total: 1, projectGroups: [{ projectId: '', total: 1 }] },
            '/api/conversations/fixture': { ...conv, messages: saved ? [{ id: 'reply', role: 'assistant', content: '最终结果：本地测试通过', processDetails: [{ eventType: 'run_policy', data: { continuousRun: true } }] }] : [] },
            '/api/conversations/fixture/plan-tasks': { tasks: [], total: 0 },
            '/api/projects': { projects: [] },
            '/api/roles': { roles: [] },
            '/api/config': { ai: { default_channel: '', channels: {} } }
        };
        assert.ok(path in results, `Unexpected API ${path}`);
        return new Response(JSON.stringify(results[path]), { headers: { 'Content-Type': 'application/json' } });
    };
    await build({ stdin: { contents: `export * as React from 'react'; export { createRoot } from 'react-dom/client'; export { MemoryRouter } from 'react-router-dom'; export { AuthProvider } from './src/lib/auth'; export { I18nProvider } from './src/lib/i18n'; export { default as Page } from './src/pages/chat'; export { default as TurnBody } from './src/pages/chat/TurnBody';`, resolveDir: frontend, loader: 'jsx' }, bundle: true, format: 'esm', platform: 'browser', jsx: 'automatic', loader: { '.css': 'empty' }, define: { 'process.env.NODE_ENV': '"test"' }, outfile: join(dir, 'ui.mjs'), logLevel: 'silent' });
    ui = await import(pathToFileURL(join(dir, 'ui.mjs')));
});

async function mountPage() {
    root = ui.createRoot(document.getElementById('root'));
    const h = ui.React.createElement;
    await ui.React.act(async () => root.render(h(ui.I18nProvider, null, h(ui.AuthProvider, null, h(ui.MemoryRouter, { initialEntries: ['/chat?conversation=fixture'] }, h(ui.Page))))));
}

test('real chat switch persists and sends continuousRun=true through the real request hook', async () => {
    await mountPage();
    let toggle = document.querySelector('[role="switch"][aria-label="持续运行"]');
    assert.ok(toggle);
    assert.equal(toggle.getAttribute('aria-checked'), 'false');
    await ui.React.act(async () => toggle.click());
    assert.equal(toggle.getAttribute('aria-checked'), 'true');
    await ui.React.act(async () => root.unmount());
    await mountPage();
    toggle = document.querySelector('[role="switch"][aria-label="持续运行"]');
    assert.equal(toggle.getAttribute('aria-checked'), 'true');
    const textarea = document.querySelector('textarea');
    await ui.React.act(async () => {
        Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value').set.call(textarea, '执行本地模拟任务');
        textarea.dispatchEvent(new window.Event('input', { bubbles: true }));
    });
    const send = document.querySelector('button[aria-label="发送"]');
    assert.ok(send && !send.disabled);
    await ui.React.act(async () => { send.click(); await new Promise(resolve => setTimeout(resolve, 100)); });
    assert.equal(requests.length, 1);
    assert.equal(requests[0].body.continuousRun, true);
    assert.equal(requests[0].body.message, '执行本地模拟任务');
    assert.ok(document.querySelector('[data-chat-summary]')?.textContent.includes('最终结果：本地测试通过'));
    await ui.React.act(async () => root.unmount());
    root = null;
});

test('quiet execution hides interim text and preserves the expanded final result', async () => {
    root = ui.createRoot(document.getElementById('root'));
    const h = ui.React.createElement;
    const props = { quiet: true, isAssistant: true, text: '这是阶段性汇报', blocks: [{ kind: 'note', id: 'fixture', title: '过程记录', message: '证据内容' }] };
    await ui.React.act(async () => root.render(h(ui.TurnBody, { ...props, streaming: true })));
    assert.ok(!document.body.textContent.includes('这是阶段性汇报'));
    assert.equal(document.querySelector('.chat-continuous-details').open, false);
    await ui.React.act(async () => root.render(h(ui.TurnBody, { ...props, streaming: false, text: '最终完整结果' })));
    assert.ok(document.querySelector('[data-chat-summary]')?.textContent.includes('最终完整结果'));
    assert.equal(document.querySelector('[data-chat-summary] details').open, true);
    await ui.React.act(async () => root.unmount()); root = null;
});

after(async () => {
    if (root) await ui.React.act(async () => root.unmount());
    dom?.window.close();
    for (const channel of messageChannels) { channel.port1.close(); channel.port2.close(); }
    globalThis.MessageChannel = NativeMessageChannel;
    if (dir) await rm(dir, { recursive: true, force: true });
});
