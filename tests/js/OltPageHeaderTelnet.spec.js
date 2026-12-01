import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { i18n } from '@/i18n';

vi.mock('@inertiajs/vue3', () => ({
    Link: { props: ['href'], template: '<a :href="href"><slot /></a>' },
    usePage: () => ({ props: { auth: { can: { manage_olt: true } } } }),
}));

vi.mock('@/Components/Shell/TelnetWindow.vue', () => ({
    __esModule: true,
    default: {
        name: 'TelnetWindow',
        props: ['olt'],
        emits: ['close'],
        template: '<div data-testid="stub-telnet-window">{{ olt.id }}:{{ olt.name }}<button data-testid="stub-telnet-close" @click="$emit(\'close\')">x</button></div>',
    },
}));

import OltPageHeader from '@/Components/SmartOlt/OltPageHeader.vue';

let wrapper;

function mountHeader(olt, family = 'cdata') {
    const route = (name, param) => {
        if (!name) return { current: () => false };
        return param !== undefined ? `/${name}/${typeof param === 'object' ? JSON.stringify(param) : param}` : `/${name}`;
    };
    globalThis.route = route;

    return mount(OltPageHeader, {
        props: { olt, title: olt.name, family },
        global: { plugins: [i18n], mocks: { route } },
    });
}

describe('OltPageHeader Telnet terminal button', () => {
    beforeEach(() => {
        i18n.global.locale.value = 'en';
    });

    afterEach(() => {
        wrapper?.unmount();
        i18n.global.locale.value = 'id';
    });

    it.each([
        ['missing can_telnet and telnet_ready (fail-closed)', { id: 1, name: 'OLT-1', ip: '10.0.0.1', cli_transport: 'telnet' }],
        ['can_telnet false', { id: 1, name: 'OLT-1', ip: '10.0.0.1', cli_transport: 'telnet', can_telnet: false, telnet_ready: true }],
        ['telnet_ready false', { id: 1, name: 'OLT-1', ip: '10.0.0.1', cli_transport: 'telnet', can_telnet: true, telnet_ready: false }],
        ['telnet_ready missing', { id: 1, name: 'OLT-1', ip: '10.0.0.1', cli_transport: 'telnet', can_telnet: true }],
        ['non-boolean truthy can_telnet', { id: 1, name: 'OLT-1', ip: '10.0.0.1', cli_transport: 'telnet', can_telnet: 1, telnet_ready: true }],
        ['ssh transport instead of telnet', { id: 1, name: 'OLT-1', ip: '10.0.0.1', cli_transport: 'ssh', can_telnet: true, telnet_ready: true }],
    ])('hides terminal button when %s', (_label, olt) => {
        wrapper = mountHeader(olt);
        expect(wrapper.find('[data-testid="olt-header-telnet"]').exists()).toBe(false);
        expect(wrapper.find('[data-testid="stub-telnet-window"]').exists()).toBe(false);
    });

    it('mounts TelnetWindow on click when can_telnet, telnet_ready, and cli_transport=telnet are all true', async () => {
        const olt = { id: 7, name: 'CDATA-GPON', ip: '10.40.0.7', cli_transport: 'telnet', can_telnet: true, telnet_ready: true };
        wrapper = mountHeader(olt);

        const button = wrapper.get('[data-testid="olt-header-telnet"]');
        expect(button.text()).toContain('Terminal');
        expect(wrapper.find('[data-testid="stub-telnet-window"]').exists()).toBe(false);

        await button.trigger('click');
        await flushPromises();

        expect(wrapper.get('[data-testid="stub-telnet-window"]').text()).toContain('7:CDATA-GPON');

        await wrapper.get('[data-testid="stub-telnet-close"]').trigger('click');
        expect(wrapper.find('[data-testid="stub-telnet-window"]').exists()).toBe(false);
    });

    it('closes an open TelnetWindow if telnet_ready becomes false', async () => {
        const olt = { id: 7, name: 'CDATA-GPON', ip: '10.40.0.7', cli_transport: 'telnet', can_telnet: true, telnet_ready: true };
        wrapper = mountHeader(olt);

        await wrapper.get('[data-testid="olt-header-telnet"]').trigger('click');
        await flushPromises();
        expect(wrapper.find('[data-testid="stub-telnet-window"]').exists()).toBe(true);

        await wrapper.setProps({ olt: { ...olt, telnet_ready: false } });
        expect(wrapper.find('[data-testid="olt-header-telnet"]').exists()).toBe(false);
        expect(wrapper.find('[data-testid="stub-telnet-window"]').exists()).toBe(false);
    });
});
