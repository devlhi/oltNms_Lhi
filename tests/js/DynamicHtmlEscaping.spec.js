import { afterEach, describe, expect, it, vi } from 'vitest';
import { mount } from '@vue/test-utils';
import { i18n } from '@/i18n';
import en from '@/lang/en.json';
import id from '@/lang/id.json';

vi.mock('@/Components/Modal.vue', () => ({
    default: { props: ['show'], template: '<div v-if="show"><slot /></div>' },
}));
vi.mock('@/Layouts/AuthenticatedLayout.vue', () => ({
    default: { template: '<main><slot name="header" /><slot /></main>' },
}));
vi.mock('@inertiajs/vue3', () => ({
    Head: { template: '<div />' },
    router: { post: vi.fn(), delete: vi.fn() },
    usePage: () => ({ props: { flash: {} } }),
    useForm: (data) => ({ ...data, errors: {}, processing: false }),
}));

import Tr069BulkModal from '@/Components/SmartOlt/Tr069BulkModal.vue';
import Settings from '@/Pages/Settings/Index.vue';

const payloads = [
    '<img src=x onerror="alert(1)">',
    '<iframe srcdoc="<script>alert(1)</script>"></iframe>',
    'OLT & <Core> "Pati" \'A\' <>',
    '&lt;img src=x onerror=alert(1)&gt;',
];
const messages = { en, id };
let wrapper;

afterEach(() => {
    wrapper?.unmount();
    i18n.global.locale.value = 'id';
});

// Use the actual app i18n plugin, including its literal message compiler, not a
// translation mock: catalog HTML/classes must survive while data stays text.
describe.each(['id', 'en'])('HTML-safe localized interpolation (%s)', (locale) => {
    it.each(payloads)('renders olt.name as text: %s', (name) => {
        i18n.global.locale.value = locale;
        wrapper = mount(Tr069BulkModal, {
            props: { show: true, olt: { id: 1, name }, slot: 1, port: 2 },
            global: { plugins: [i18n] },
        });

        const intro = wrapper.find('p.mt-2');
        expect(intro.findAll('img, iframe, script, svg, [onerror], [onload]')).toHaveLength(0);
        expect(intro.findAll('strong')[1].text()).toBe(name);

        const expected = document.createElement('p');
        expected.innerHTML = messages[locale].tr069.intro.replace('{slot}', '1').replace('{port}', '2');
        expected.querySelectorAll('strong')[1].textContent = name;
        expect(intro.element.innerHTML).toBe(expected.innerHTML);
    });

    it.each(payloads)('keeps API URL text and original span styling: %s', (url) => {
        i18n.global.locale.value = locale;
        wrapper = mount(Settings, {
            props: {
                general: { app_name: 'NMS', app_version: '1.0', logo_url: null },
                telegram: { enabled: false },
                fcm: { enabled: false },
                api: { enabled: true, base_url: url, public_status_url: '', tokens: [] },
            },
            global: { plugins: [i18n], stubs: { ConfirmModal: true } },
        });

        const endpoint = wrapper.findAll('span.font-mono.text-slate-300')
            .find((span) => span.text() === `${url}/onus`);
        expect(endpoint).toBeDefined();
        const hint = endpoint.element.parentElement;
        expect(hint.querySelector('img, iframe, script, svg, [onerror], [onload]')).toBeNull();

        const expected = document.createElement('p');
        expected.innerHTML = messages[locale].settings.api_base_hint;
        expected.querySelector('span').textContent = `${url}/onus`;
        expect(hint.innerHTML).toBe(expected.innerHTML);
        expect(hint.querySelector('span.text-cyan-300').textContent).toBe('Authorization: Bearer <token>');
    });
});
