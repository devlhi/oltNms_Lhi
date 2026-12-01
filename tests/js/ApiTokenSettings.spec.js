import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mount } from '@vue/test-utils';
import { reactive } from 'vue';
import { i18n } from '@/i18n';

const postCalls = [];
const deleteCalls = [];

vi.mock('@/Layouts/AuthenticatedLayout.vue', () => ({
    default: { template: '<main><slot name="header" /><slot /></main>' },
}));

vi.mock('@/Components/ConfirmModal.vue', () => ({
    default: { props: ['state'], template: '<div />' },
}));

vi.mock('@inertiajs/vue3', () => ({
    Head: { template: '<div />' },
    router: {
        post: vi.fn(),
        delete: (...args) => deleteCalls.push(args),
    },
    usePage: () => ({ props: { flash: {} } }),
    useForm: (initial) => {
        const defaults = JSON.parse(JSON.stringify(initial));
        const form = reactive({
            ...JSON.parse(JSON.stringify(initial)),
            errors: {},
            processing: false,
            recentlySuccessful: false,
            post(url, options = {}) {
                const payload = Object.fromEntries(
                    Object.keys(defaults).map((k) => [k, JSON.parse(JSON.stringify(form[k]))]),
                );
                postCalls.push({ url, payload });
                options.onSuccess?.();
            },
            put: vi.fn(),
            reset(...fields) {
                const keys = fields.length ? fields : Object.keys(defaults);
                for (const key of keys) {
                    form[key] = JSON.parse(JSON.stringify(defaults[key]));
                }
            },
        });
        return form;
    },
}));

import Settings from '@/Pages/Settings/Index.vue';

const ALL_PERMISSIONS = [
    'olt:read',
    'onu:rename',
    'onu:vlan',
    'onu:control',
    'onu:delete',
    'olt:vlan',
    'olt:config:save',
    'olt:telnet',
];

const PRESETS = {
    goradius: ['olt:read', 'onu:rename', 'onu:vlan', 'onu:control', 'olt:config:save'],
    read_only: ['olt:read'],
    full: ['*'],
};

const OLTS = [
    { id: 1, name: 'OLT-Core-1', ip: '10.10.0.1', vendor: 'ZTE C320' },
    { id: 2, name: 'OLT-CData-2', ip: '10.10.0.2', vendor: 'C-Data GPON' },
];

let wrapper;

function mountSettings(apiOverrides = {}) {
    globalThis.route = (name, param) => (param !== undefined ? `/${name}/${param}` : `/${name}`);

    return mount(Settings, {
        props: {
            general: { app_name: 'NMS', app_version: '1.0', logo_url: null },
            telegram: { enabled: false },
            fcm: { enabled: false },
            api: {
                enabled: true,
                base_url: 'https://nms.test/api/v1',
                public_status_url: 'https://nms.test/api/v1/public/status',
                new_token: null,
                default_preset: 'goradius',
                permissions: ALL_PERMISSIONS,
                presets: PRESETS,
                olts: OLTS,
                max_expires_days: 3650,
                tokens: [],
                ...apiOverrides,
            },
        },
        global: { plugins: [i18n] },
    });
}

describe('Settings API key form & token metadata', () => {
    beforeEach(() => {
        postCalls.length = 0;
        deleteCalls.length = 0;
        i18n.global.locale.value = 'en';
    });

    afterEach(() => {
        wrapper?.unmount();
        i18n.global.locale.value = 'id';
    });

    it('defaults to GoRadius preset without destructive/telnet/uplink VLAN permissions and blocks submit until OLT scope is chosen', async () => {
        wrapper = mountSettings();

        const preset = wrapper.get('[data-testid="api-key-preset"]');
        expect(preset.element.value).toBe('goradius');

        const chipsText = wrapper.get('[data-testid="api-key-preset-chips"]').text();
        expect(chipsText).toContain('olt:read');
        expect(chipsText).toContain('onu:vlan');
        expect(chipsText).not.toContain('onu:delete');
        expect(chipsText).not.toContain('olt:vlan');
        expect(chipsText).not.toContain('olt:telnet');

        // Name filled, but no OLT selected and all_olts unchecked -> submit stays disabled.
        await wrapper.get('#token_name').setValue('GoRadius Prod');
        expect(wrapper.get('[data-testid="api-key-submit"]').attributes('disabled')).toBeDefined();
        expect(wrapper.find('[data-testid="api-key-scope-hint"]').exists()).toBe(true);

        // Selecting an OLT explicitly enables submission with the GoRadius payload.
        await wrapper.get('[data-testid="api-key-olt-1"]').setValue(true);
        await wrapper.get('[data-testid="api-key-expires-days"]').setValue('90');
        expect(wrapper.get('[data-testid="api-key-submit"]').attributes('disabled')).toBeUndefined();

        await wrapper.get('[data-testid="api-key-form"]').trigger('submit');
        expect(postCalls).toHaveLength(1);
        expect(postCalls[0].url).toBe('/settings.api-tokens.store');
        expect(postCalls[0].payload).toMatchObject({
            name: 'GoRadius Prod',
            preset: 'goradius',
            all_olts: false,
            olt_ids: [1],
            expires_days: 90,
        });
    });

    it('supports advanced explicit custom permissions without ever exposing wildcard', async () => {
        wrapper = mountSettings();

        await wrapper.get('[data-testid="api-key-advanced-toggle"]').trigger('click');
        expect(wrapper.find('[data-testid="api-key-permissions-matrix"]').exists()).toBe(true);
        expect(wrapper.find('[data-testid="api-key-perm-*"]').exists()).toBe(false);

        // Toggle onu:delete on -> switches preset to custom.
        await wrapper.get('[data-testid="api-key-perm-onu:delete"]').setValue(true);
        expect(wrapper.get('[data-testid="api-key-preset"]').element.value).toBe('custom');

        await wrapper.get('#token_name').setValue('Custom Ops');
        await wrapper.get('[data-testid="api-key-olt-2"]').setValue(true);
        await wrapper.get('[data-testid="api-key-form"]').trigger('submit');

        expect(postCalls).toHaveLength(1);
        expect(postCalls[0].payload.preset).toBe('custom');
        expect(postCalls[0].payload.permissions).toContain('onu:delete');
        expect(postCalls[0].payload.permissions).not.toContain('*');
        expect(postCalls[0].payload.olt_ids).toEqual([2]);
    });

    it('requires explicit All OLTs checkbox for legacy full preset and clears selected OLTs', async () => {
        wrapper = mountSettings();

        await wrapper.get('#token_name').setValue('Legacy Integration');
        await wrapper.get('[data-testid="api-key-olt-1"]').setValue(true);
        await wrapper.get('[data-testid="api-key-preset"]').setValue('full');
        await wrapper.get('[data-testid="api-key-preset"]').trigger('change');

        expect(wrapper.find('[data-testid="api-key-full-warning"]').exists()).toBe(true);
        expect(wrapper.find('[data-testid="api-key-olt-list"]').exists()).toBe(false);
        expect(wrapper.get('[data-testid="api-key-submit"]').attributes('disabled')).toBeDefined();

        await wrapper.get('[data-testid="api-key-all-olts"]').setValue(true);
        expect(wrapper.get('[data-testid="api-key-submit"]').attributes('disabled')).toBeUndefined();

        await wrapper.get('[data-testid="api-key-form"]').trigger('submit');
        expect(postCalls).toHaveLength(1);
        expect(postCalls[0].payload).toMatchObject({
            name: 'Legacy Integration',
            preset: 'full',
            all_olts: true,
            olt_ids: [],
        });
    });

    it('rejects out-of-range expiry days client-side and renders token metadata in the list', async () => {
        wrapper = mountSettings({
            tokens: [
                {
                    id: 10,
                    name: 'Legacy Key',
                    abilities: ['*'],
                    is_wildcard: true,
                    olt_scope_mode: 'wildcard',
                    olt_ids: [],
                    olts: [],
                    expires_at: null,
                    is_expired: false,
                    last_used_at: null,
                    created_at: '2026-11-01T00:00:00Z',
                },
                {
                    id: 11,
                    name: 'GoRadius Key',
                    abilities: ['olt:read', 'onu:vlan'],
                    is_wildcard: false,
                    olt_scope_mode: 'restricted',
                    olt_ids: [1],
                    olts: [{ id: 1, name: 'OLT-Core-1' }],
                    expires_at: '2026-01-01T00:00:00Z',
                    is_expired: true,
                    last_used_at: null,
                    created_at: '2026-10-01T00:00:00Z',
                },
            ],
        });

        await wrapper.get('#token_name').setValue('Bad Expiry');
        await wrapper.get('[data-testid="api-key-all-olts"]').setValue(true);
        await wrapper.get('[data-testid="api-key-expires-days"]').setValue('3651');
        expect(wrapper.get('[data-testid="api-key-submit"]').attributes('disabled')).toBeDefined();

        const tableText = wrapper.get('[data-testid="api-key-table"]').text();
        expect(tableText).toContain('Legacy Key');
        expect(tableText).toContain('Full (*)');
        expect(tableText).toContain('GoRadius Key');
        expect(tableText).toContain('onu:vlan');
        expect(tableText).toContain('OLT-Core-1');
        expect(tableText).toContain('Expired');
    });
});
