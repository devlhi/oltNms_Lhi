import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';

const axiosPost = vi.fn();
const terminalInstances = [];
const fitInstances = [];
const socketInstances = [];

vi.mock('axios', () => ({
    default: {
        post: (...args) => axiosPost(...args),
    },
}));

vi.mock('vue-i18n', () => ({
    useI18n: () => ({
        t: (key, params) => (params?.url ? `${key}:${params.url}` : key),
    }),
}));

vi.mock('@xterm/xterm/css/xterm.css', () => ({}));

vi.mock('@xterm/xterm', () => ({
    Terminal: vi.fn().mockImplementation(function MockTerminal() {
        const instance = {
            loadAddon: vi.fn(),
            open: vi.fn(),
            write: vi.fn(),
            writeln: vi.fn(),
            dispose: vi.fn(),
            onDataHandler: null,
            onData(handler) {
                this.onDataHandler = handler;
            },
        };
        terminalInstances.push(instance);
        return instance;
    }),
}));

vi.mock('@xterm/addon-fit', () => ({
    FitAddon: vi.fn().mockImplementation(function MockFitAddon() {
        const instance = { fit: vi.fn() };
        fitInstances.push(instance);
        return instance;
    }),
}));

import TelnetWindow from '@/Components/Shell/TelnetWindow.vue';

function createDeferred() {
    let resolve;
    let reject;
    const promise = new Promise((res, rej) => {
        resolve = res;
        reject = rej;
    });
    return { promise, resolve, reject };
}

class MockWebSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;

    constructor(url) {
        this.url = url;
        this.readyState = MockWebSocket.CONNECTING;
        this.binaryType = '';
        this.onopen = null;
        this.onmessage = null;
        this.onclose = null;
        this.onerror = null;
        this.send = vi.fn();
        this.close = vi.fn(() => {
            this.readyState = MockWebSocket.CLOSED;
        });
        socketInstances.push(this);
    }
}

const oltA = { id: 11, name: 'OLT-A', ip: '10.30.0.11' };
const oltB = { id: 22, name: 'OLT-B', ip: '10.30.0.22' };

function mountWindow(olt = oltA) {
    return mount(TelnetWindow, {
        props: { olt },
        global: {
            mocks: { $t: (key) => key },
            stubs: { Teleport: true },
        },
    });
}

describe('TelnetWindow lifecycle & safe error handling', () => {
    const OriginalWebSocket = globalThis.WebSocket;

    beforeEach(() => {
        axiosPost.mockReset();
        terminalInstances.length = 0;
        fitInstances.length = 0;
        socketInstances.length = 0;
        globalThis.WebSocket = MockWebSocket;
        globalThis.route = vi.fn((name, id) => `/smartolt/${id}/telnet/token`);
    });

    afterEach(() => {
        globalThis.WebSocket = OriginalWebSocket;
        vi.restoreAllMocks();
    });

    it('redacts token query from status, terminal output, and logs on WebSocket error', async () => {
        const secretToken = 'TOP_SECRET_TICKET_TOKEN_12345';
        const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {});
        const consoleWarn = vi.spyOn(console, 'warn').mockImplementation(() => {});
        const consoleLog = vi.spyOn(console, 'log').mockImplementation(() => {});

        axiosPost.mockResolvedValue({
            data: { ws_url: `ws://127.0.0.1:6002?token=${secretToken}#frag` },
        });

        const wrapper = mountWindow(oltA);
        await flushPromises();

        expect(socketInstances).toHaveLength(1);
        socketInstances[0].onerror();
        await flushPromises();

        const terminalOutput = terminalInstances[0].writeln.mock.calls.map((c) => c[0]).join('\n');
        const renderedText = wrapper.text();

        expect(renderedText).toContain('shell.telnet_ws_error:ws://127.0.0.1:6002');
        expect(renderedText).not.toContain(secretToken);
        expect(renderedText).not.toContain('token=');
        expect(terminalOutput).toContain('ws://127.0.0.1:6002');
        expect(terminalOutput).not.toContain(secretToken);
        expect(terminalOutput).not.toContain('token=');
        expect(consoleError).not.toHaveBeenCalled();
        expect(consoleWarn).not.toHaveBeenCalled();
        expect(consoleLog).not.toHaveBeenCalled();

        wrapper.unmount();
    });

    it('redacts token query when WebSocket constructor throws synchronously', async () => {
        const secretToken = 'SYNC_THROW_SECRET_987';
        globalThis.WebSocket = vi.fn(function MockFailingWebSocket() {
            throw new Error(`Failed ws://127.0.0.1:6002/telnet-ws?token=${secretToken}`);
        });
        axiosPost.mockResolvedValue({
            data: { ws_url: `wss://nms.kusumavision.net/telnet-ws?token=${secretToken}` },
        });

        const wrapper = mountWindow(oltA);
        await flushPromises();

        const terminalOutput = terminalInstances[0].writeln.mock.calls.map((c) => c[0]).join('\n');
        expect(wrapper.text()).toContain('wss://nms.kusumavision.net/telnet-ws');
        expect(wrapper.text()).not.toContain(secretToken);
        expect(terminalOutput).toContain('wss://nms.kusumavision.net/telnet-ws');
        expect(terminalOutput).not.toContain(secretToken);

        wrapper.unmount();
    });

    it('never opens WebSocket for stale token response after unmount or close', async () => {
        const pending = createDeferred();
        axiosPost.mockReturnValue(pending.promise);

        const wrapper = mountWindow(oltA);
        await flushPromises();

        expect(axiosPost).toHaveBeenCalledTimes(1);
        const signal = axiosPost.mock.calls[0][2]?.signal;
        expect(signal?.aborted).toBe(false);

        wrapper.unmount();
        expect(signal?.aborted).toBe(true);

        pending.resolve({ data: { ws_url: 'ws://127.0.0.1:6002?token=stale-token' } });
        await flushPromises();

        expect(socketInstances).toHaveLength(0);
    });

    it('handles OLT switch race: ignores stale token result and stale WebSocket callbacks', async () => {
        const firstToken = createDeferred();
        const secondToken = createDeferred();
        axiosPost
            .mockReturnValueOnce(firstToken.promise)
            .mockReturnValueOnce(secondToken.promise);

        const wrapper = mountWindow(oltA);
        await flushPromises();

        // Switch from OLT-A to OLT-B while OLT-A token request is still in-flight.
        await wrapper.setProps({ olt: oltB });
        await flushPromises();

        expect(terminalInstances).toHaveLength(2);
        expect(terminalInstances[0].dispose).toHaveBeenCalledTimes(1);

        // OLT-A resolves late — must NOT open a socket or mutate OLT-B state.
        firstToken.resolve({ data: { ws_url: 'ws://127.0.0.1:6002?token=old-olt-a' } });
        await flushPromises();
        expect(socketInstances).toHaveLength(0);

        // OLT-B resolves and connects.
        secondToken.resolve({ data: { ws_url: 'ws://127.0.0.1:6002?token=new-olt-b' } });
        await flushPromises();
        expect(socketInstances).toHaveLength(1);
        expect(socketInstances[0].url).toBe('ws://127.0.0.1:6002?token=new-olt-b');

        const socketB = socketInstances[0];
        const savedOnOpen = socketB.onopen;
        const savedOnMessage = socketB.onmessage;
        const savedOnError = socketB.onerror;
        const savedOnClose = socketB.onclose;

        // Close window (olt -> null) and fire late callbacks on the detached socket.
        await wrapper.setProps({ olt: null });
        await flushPromises();

        expect(socketB.close).toHaveBeenCalledTimes(1);
        expect(terminalInstances[1].dispose).toHaveBeenCalledTimes(1);

        savedOnOpen();
        savedOnMessage({ data: 'stale output' });
        savedOnError();
        savedOnClose();
        await flushPromises();

        expect(terminalInstances[1].write).not.toHaveBeenCalled();
        expect(terminalInstances[1].writeln).not.toHaveBeenCalled();

        wrapper.unmount();
    });

    it('ignores stale axios rejection after switching OLT without tainting the active terminal', async () => {
        const firstToken = createDeferred();
        const secondToken = createDeferred();
        axiosPost
            .mockReturnValueOnce(firstToken.promise)
            .mockReturnValueOnce(secondToken.promise);

        const wrapper = mountWindow(oltA);
        await flushPromises();

        await wrapper.setProps({ olt: oltB });
        await flushPromises();

        secondToken.resolve({ data: { ws_url: 'ws://127.0.0.1:6002?token=olt-b-token' } });
        await flushPromises();

        const socketB = socketInstances[0];
        socketB.readyState = MockWebSocket.OPEN;
        socketB.onopen();
        await flushPromises();

        firstToken.reject(new Error('network error for ws://127.0.0.1:6002?token=old-secret'));
        await flushPromises();

        expect(wrapper.text()).toContain('Tersambung');
        expect(wrapper.text()).not.toContain('telnet_token_failed');
        expect(wrapper.text()).not.toContain('old-secret');
        expect(terminalInstances[1].writeln).not.toHaveBeenCalled();

        wrapper.unmount();
    });

    it('keeps xterm CR bytes unchanged when forwarding input to WebSocket', async () => {
        axiosPost.mockResolvedValue({
            data: { ws_url: 'ws://127.0.0.1:6002?token=ok-token' },
        });

        const wrapper = mountWindow(oltA);
        await flushPromises();

        const socket = socketInstances[0];
        socket.readyState = MockWebSocket.OPEN;
        socket.onopen();
        await flushPromises();

        terminalInstances[0].onDataHandler('show version\r');

        expect(socket.send).toHaveBeenCalledTimes(1);
        const sentBytes = Array.from(socket.send.mock.calls[0][0]);
        expect(sentBytes).toEqual(Array.from(new TextEncoder().encode('show version\r')));
        expect(sentBytes[sentBytes.length - 1]).toBe(0x0d);

        wrapper.unmount();
    });
});
