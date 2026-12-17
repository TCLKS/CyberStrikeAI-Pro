// The existing chat keeps its layout. Only this per-conversation switch is new.
var chatContinuousMemory = {};
var chatContinuousStorageBlocked = false;

function chatContinuousPreferences() {
    if (chatContinuousStorageBlocked) return chatContinuousMemory;
    try {
        const saved = JSON.parse(localStorage.getItem('csai-chat-continuous-run') || '{}');
        if (saved && typeof saved === 'object' && !Array.isArray(saved)) chatContinuousMemory = saved;
    } catch (e) { /* Private browsing/storage failures must not block sending. */ }
    return chatContinuousMemory;
}

function chatContinuousConversationId() {
    return typeof currentConversationId !== 'undefined' ? currentConversationId : window.currentConversationId;
}

function isChatContinuousRunEnabled(conversationId) {
    return chatContinuousPreferences()[String(conversationId || '__new__')] === true;
}

function rememberChatContinuousRun(conversationId, enabled) {
    const preferences = chatContinuousPreferences();
    preferences[String(conversationId || '__new__')] = enabled === true;
    try { localStorage.setItem('csai-chat-continuous-run', JSON.stringify(preferences)); } catch (e) { chatContinuousStorageBlocked = true; }
    refreshChatContinuousRun();
}

function refreshChatContinuousRun() {
    const button = document.getElementById('chat-continuous-run');
    if (!button) return;
    button.setAttribute('aria-checked', isChatContinuousRunEnabled(chatContinuousConversationId()) ? 'true' : 'false');
    button.disabled = typeof isCurrentChatTaskActive === 'function' && isCurrentChatTaskActive();
}

function toggleChatContinuousRun() {
    if (typeof isCurrentChatTaskActive === 'function' && isCurrentChatTaskActive()) return;
    const id = chatContinuousConversationId();
    rememberChatContinuousRun(id, !isChatContinuousRunEnabled(id));
}

function quietChatContinuousProgress(progressId) {
    const node = document.getElementById(progressId);
    if (!node || node.dataset.continuousRun === 'true') return;
    node.dataset.continuousRun = 'true';
    const timeline = document.getElementById(progressId + '-timeline');
    if (timeline && timeline.classList.contains('expanded') && typeof toggleProgressDetails === 'function') {
        toggleProgressDetails(progressId);
    }
}

window.addEventListener('conversation-changed', refreshChatContinuousRun);
window.addEventListener('storage', function (event) {
    if (event.key === 'csai-chat-continuous-run' || event.key === null) refreshChatContinuousRun();
});
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', refreshChatContinuousRun);
else refreshChatContinuousRun();
