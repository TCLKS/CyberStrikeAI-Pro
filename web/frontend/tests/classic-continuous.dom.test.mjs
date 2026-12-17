import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { JSDOM } from 'jsdom';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const html = read('../../templates/index.html');
const helper = read('../../static/js/chat-continuous.js');
const chat = read('../../static/js/chat.js');
const monitor = read('../../static/js/monitor.js');

function harness(t) {
    const dom = new JSDOM(html, { url: 'http://localhost/#chat', runScripts: 'outside-only', pretendToBeVisual: true });
    t.after(() => dom.window.close());
    const w = dom.window;
    w.eval('var currentConversationId = null;');
    w.isCurrentChatTaskActive = () => false;
    w.eval(helper);
    w.refreshChatContinuousRun();
    // JSDOM outside-only does not run inline attributes. Bind the exact handler.
    w.document.getElementById('chat-continuous-run').onclick = w.toggleChatContinuousRun;
    return w;
}

test('original page has one switch; it persists across reload and isolates conversations', t => {
    const w = harness(t);
    const toggle = w.document.getElementById('chat-continuous-run');
    assert.equal(w.document.querySelectorAll('#chat-continuous-run').length, 1);
    assert.ok(w.document.querySelector('header .header-content .header-actions'));
    assert.ok(w.document.querySelector('#page-dashboard'));
    assert.equal(toggle.getAttribute('aria-checked'), 'false');
    toggle.click();
    assert.equal(toggle.getAttribute('aria-checked'), 'true');
    const saved = w.localStorage.getItem('csai-chat-continuous-run');
    const reloaded = harness(t);
    reloaded.localStorage.setItem('csai-chat-continuous-run', saved);
    reloaded.refreshChatContinuousRun();
    assert.equal(reloaded.document.getElementById('chat-continuous-run').getAttribute('aria-checked'), 'true');
    w.rememberChatContinuousRun('first', true);
    w.eval("currentConversationId = 'second'");
    w.dispatchEvent(new w.CustomEvent('conversation-changed'));
    assert.equal(toggle.getAttribute('aria-checked'), 'false');
    w.eval("currentConversationId = 'first'");
    w.dispatchEvent(new w.CustomEvent('conversation-changed'));
    assert.equal(toggle.getAttribute('aria-checked'), 'true');
    w.isCurrentChatTaskActive = () => true;
    w.refreshChatContinuousRun();
    assert.equal(toggle.disabled, true);
    w.toggleChatContinuousRun();
    assert.equal(w.isChatContinuousRunEnabled('first'), true);
});

test('quiet mode collapses once, retains evidence and allows manual expansion', t => {
    const w = harness(t);
    const node = w.document.createElement('div');
    node.id = 'progress';
    node.innerHTML = '<div id="progress-timeline" class="expanded">已保存的证据</div>';
    w.document.body.append(node);
    w.toggleProgressDetails = id => w.document.getElementById(id + '-timeline').classList.toggle('expanded');
    w.quietChatContinuousProgress('progress');
    assert.equal(node.dataset.continuousRun, 'true');
    assert.equal(node.firstChild.classList.contains('expanded'), false);
    assert.match(node.textContent, /已保存的证据/);
    w.toggleProgressDetails('progress');
    w.quietChatContinuousProgress('progress');
    assert.equal(node.firstChild.classList.contains('expanded'), true);
});

// Exercise the actual sendMessage function, rather than a duplicated payload
// builder. Unrelated upload, navigation and rendering services are test doubles.
for (const mode of ['single', 'deep', 'plan_execute', 'supervisor']) {
    test(`original sendMessage sends continuousRun and binds the new conversation (${mode})`, async t => {
        const w = harness(t);
        w.TextDecoder = TextDecoder;
        w.AbortController = AbortController;
        w.eval(`var chatAttachments = [], chatConversationNavigationSeq = 0, draftSaveTimer = null;
            var DRAFT_STORAGE_KEY = 'fixture', HITL_MODE_OFF = 'off', DEFAULT_HITL_TIMEOUT_SECONDS = 60;
            var CHAT_AGENT_MODE_SINGLE = 'single'; var multiAgentAPIEnabled = true;`);
        for (const name of ['waitForHitlConfigReady', 'loadActiveTasks', 'clearChatDraft', 'renderChatFileChips', 'registerProgressTask', 'updateChatPrimaryActionState', 'saveConversationAgentModePreference', 'invalidateConversationLiteCache']) w[name] = () => {};
        w.addMessage = () => {};
        w.selectedChatAIChannelId = () => '';
        w.readHitlConfigFromForm = () => ({ mode: 'off' });
        w.normalizeHitlMode = value => value;
        w.buildReasoningRequestPayload = () => null;
        w.shouldIgnoreLiveChatStreamEvent = () => false;
        w.chatAgentModeIsPi = value => value !== 'single';
        w.clearLiveChatStreamIfOwned = () => { w.__csAgentLiveStream = null; return true; };
        w.addProgressMessage = () => {
            const node = w.document.createElement('div'); node.id = 'progress';
            w.document.body.append(node); return node.id;
        };
        const events = [
            { type: 'conversation', data: { conversationId: 'assigned' } },
            { type: 'response', message: '最终结果', data: { conversationId: 'assigned', finalized: true } },
            { type: 'done', data: { conversationId: 'assigned' } }
        ];
        const received = [];
        w.handleStreamEvent = event => {
            received.push(event);
            if (event.data?.conversationId) w.eval(`currentConversationId = ${JSON.stringify(event.data.conversationId)}`);
        };
        let sent;
        w.apiFetch = async (path, options) => {
            sent = { path, body: JSON.parse(options.body) };
            return new Response(events.map(event => 'data: ' + JSON.stringify(event) + '\n\n').join(''));
        };
        w.eval(chat.slice(chat.indexOf('async function sendMessage('), chat.indexOf('// ---------- 对话文件上传 ----------')));
        w.document.getElementById('agent-mode-select').value = mode;
        w.document.getElementById('chat-input').value = '本地模拟任务';
        w.document.getElementById('chat-continuous-run').click();
        await w.sendMessage();
        assert.equal(sent.path, mode === 'single' ? '/api/agent/stream' : '/api/multi-agent/stream');
        assert.equal(sent.body.continuousRun, true);
        assert.equal(sent.body.message, '本地模拟任务');
        if (mode !== 'single') assert.equal(sent.body.orchestration, mode);
        assert.equal(w.isChatContinuousRunEnabled('assigned'), true);
        assert.equal(received.filter(event => event.type === 'response').length, 1);
        assert.equal(w.document.getElementById('progress').dataset.continuousRun, 'true');
    });
}

test('blocked final response keeps the backend deliverable visible', t => {
    const w = harness(t);
    // Run the actual final-text selection from the response handler.
    const start = monitor.indexOf('            const bubbleText =');
    const end = monitor.indexOf('\n\n', start);
    w.finalizationNoticeMarkdown = () => '仅诊断';
    w.eval(`const resolvedResponseText = '已有结果\\n尚有未完成步骤', responseData = { finalized: false }, event = {message: resolvedResponseText};
        ${monitor.slice(start, end)}
        window.resultText = bubbleText;`);
    assert.equal(w.resultText, '已有结果\n尚有未完成步骤');
});
