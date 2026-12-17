import { test, expect, ready, CONVERSATION, label } from './fixtures.mjs';

test('continuous switch persists per conversation and is sent to the agent', async ({ page, mockApi }) => {
    mockApi.respond('GET', '/api/agent-loop/tasks', { json: { tasks: [] } });
    await page.goto(`/static/app/#/chat?conversation=${CONVERSATION.id}`);
    let main = await ready(page);
    const toggle = () => main.getByRole('switch', { name: '持续运行', exact: true });
    await expect(toggle()).not.toBeChecked();
    await toggle().click();
    await expect(toggle()).toBeChecked();
    await page.reload();
    main = await ready(page);
    await expect(toggle()).toBeChecked();
    mockApi.enableChatStream('完成本地测试');
    await main.getByRole('textbox', { name: label('chat.composerLabel', '对话内容'), exact: true }).fill('完成本地测试');
    await main.getByRole('button', { name: label('chat.send', '发送'), exact: true }).click();
    await expect.poll(() => mockApi.calls('POST', '/api/agent/stream').length).toBe(1);
    expect(mockApi.calls('POST', '/api/agent/stream')[0].body.continuousRun).toBe(true);
});

test('continuous history collapses intermediate records and retains the final result', async ({ page, mockApi }) => {
    mockApi.respond('GET', '/api/agent-loop/tasks', { json: { tasks: [] } });
    mockApi.respond('GET', `/api/conversations/${CONVERSATION.id}`, { json: {
        ...CONVERSATION,
        messages: [{ id: 'continuous-answer', role: 'assistant', content: '最终结果：证据已保存', processDetails: [
            { eventType: 'run_policy', data: { continuousRun: true } },
            { eventType: 'planning', message: '这是中间汇报' },
            { eventType: 'tool_call', data: { toolName: 'record_vulnerability', toolCallId: 'fixture', arguments: {} } },
            { eventType: 'tool_result', message: '保存成功', data: { toolName: 'record_vulnerability', toolCallId: 'fixture', success: true } }
        ] }]
    } });
    await page.goto(`/static/app/#/chat?conversation=${CONVERSATION.id}`);
    const main = await ready(page);
    await expect(main.getByText('最终结果：证据已保存', { exact: true })).toBeVisible();
    const records = main.locator('.chat-continuous-details');
    await expect(records).not.toHaveAttribute('open', '');
    await expect(main.getByText('这是中间汇报', { exact: true })).not.toBeVisible();
    await records.locator('summary').click();
    await expect(records).toHaveAttribute('open', '');
    expect(mockApi.writes()).toEqual([]);
});
