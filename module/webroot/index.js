// KernelSU exec wrapper
let _cbId = 0;
function exec(cmd) {
    return new Promise((resolve) => {
        const key = `_nm_cb_${Date.now()}_${_cbId++}`;
        const cleanup = () => { delete window[key]; };
        window[key] = (errno, stdout, stderr) => {
            cleanup();
            resolve({ errno, stdout: stdout || '', stderr: stderr || '' });
        };
        try {
            if (typeof ksu !== 'undefined' && ksu.exec) {
                ksu.exec(cmd, '{}', key);
            } else {
                cleanup();
                resolve({ errno: 1, stdout: '', stderr: 'ksu not defined' });
            }
        } catch (e) {
            cleanup();
            resolve({ errno: 1, stdout: '', stderr: e?.message || 'failed' });
        }
    });
}

function showToast(msg) {
    if (typeof ksu !== 'undefined' && ksu.toast) {
        try { ksu.toast(msg); } catch (e) {}
    }
}

// i18n Engine
const LOCALE_NAMES = {
    en: 'English',
    es: 'Español',
    id: 'Bahasa Indonesia',
    de: 'Deutsch',
    zh: '简体中文',
    ru: 'Русский',
    pl: 'Polski',
    tr: 'Türkçe',
    vi: 'Tiếng Việt',
    bn: 'বাংলা',
    ja: '日本語',
    ar: 'العربية',
    'ar-dz': 'العربية (الدارجة الجزائرية)'
};
const RTL_LOCALES = new Set(['ar', 'ar-dz']);

const numberFormatterCache = Object.create(null);

function formatNumber(value) {
    let formatter = numberFormatterCache[activeLocale];
    if (!formatter) {
        formatter = new Intl.NumberFormat(activeLocale);
        numberFormatterCache[activeLocale] = formatter;
    }
    return formatter.format(value);
}

let activeLocale = 'en', translations = {};
let driverAvailable = false;

const TPL_RE = /{{\s*([^\s}]+(?:[ \t]+[^\s}]+)*)\s*}}/g;
const translate = (key, reps) => {
    const str = translations[key] ?? key;
    return reps ? String(str).replace(TPL_RE, (_, n) => {
            const value = reps[n];
            if (typeof value === 'number') return formatNumber(value);
            return value ?? '';
        }) : str;
};

const translationsCache = {}; 
let cachedI18nNodes = null;

async function setAppLocale(locale, refreshView = true) {
    activeLocale = locale in LOCALE_NAMES ? locale : 'en';

    await Promise.all(Array.from(new Set(['en', activeLocale]), async loc => {
        if (translationsCache[loc]) return;
        try {
            const response = await fetch(`./locales/${loc}.json`);
            translationsCache[loc] = response.ok ? await response.json() : {};
        } catch { translationsCache[loc] = {}; }
    }));

    translations = { ...(translationsCache['en'] || {}), ...(translationsCache[activeLocale] || {}) };
    document.documentElement.lang = activeLocale;
    document.documentElement.dir = RTL_LOCALES.has(activeLocale) ? 'rtl' : 'ltr';
    localStorage.setItem('nm_locale', activeLocale);
    if (!cachedI18nNodes) cachedI18nNodes = document.querySelectorAll('[data-i18n]');

    cachedI18nNodes.forEach(el => {
        const key = el.dataset.i18n;
        if (!(key in translations)) {
            if (el._i18nApplied) {
                // key was removed after being applied before; fall back to original HTML text
                const fallback = el.dataset.i18nFallback;
                if (fallback !== undefined) {
                    const targetAttr = el.dataset.i18nAttr;
                    if (targetAttr) el.setAttribute(targetAttr, fallback);
                    else if ('placeholder' in el) el.placeholder = fallback;
                    else el.textContent = fallback;
                }
            }
            return;
        }

        if (!el._i18nApplied) {
            const targetAttr = el.dataset.i18nAttr;
            el.dataset.i18nFallback = targetAttr ? (el.getAttribute(targetAttr) || '') : ('placeholder' in el ? (el.placeholder || '') : (el.textContent || ''));
            el._i18nApplied = true;
        }
        const text = translate(key);
        const targetAttr = el.dataset.i18nAttr;

        if (targetAttr) el.setAttribute(targetAttr, text);
        else if ('placeholder' in el) el.placeholder = text;
        else el.textContent = text;
    });

    renderLanguagePicker();
    if (typeof renderThemePicker === 'function') renderThemePicker();
    const activeViewId = document.querySelector('.view-content.active')?.id;

    for (const id in viewLoadState) viewLoadState[id] = id === activeViewId;
    if (refreshView && activeViewId && activeViewId !== 'view-options') refreshCurrentView();
}

function renderLanguagePicker() {
    const wrapper = document.getElementById('lang-select-wrapper');
    const valueDisplay = document.getElementById('lang-select-value');
    const menu = document.getElementById('lang-select-menu');
    if (!wrapper || !valueDisplay || !menu) return;

    menu.replaceChildren();
    for (const loc in LOCALE_NAMES) {
        const optionEl = document.createElement('div');
        optionEl.className = `custom-select-option ${loc === activeLocale ? 'selected' : ''}`;
        optionEl.textContent = LOCALE_NAMES[loc];
        if (loc === activeLocale) valueDisplay.textContent = LOCALE_NAMES[loc];
        
        optionEl.onclick = (e) => {
            e.stopPropagation();
            wrapper.classList.remove('open');
            if (loc !== activeLocale) setTimeout(() => setAppLocale(loc), 0);
        };
        menu.appendChild(optionEl);
    }

    if (!wrapper.dataset.listenerAttached) {
        document.getElementById('lang-select-trigger').onclick = (e) => { 
            e.stopPropagation();
            document.querySelectorAll('.custom-select-wrapper.open').forEach(w => {
                if (w !== wrapper) w.classList.remove('open');
            });
            wrapper.classList.toggle('open'); 
        };
        document.addEventListener('click', () => wrapper.classList.remove('open'));
        wrapper.dataset.listenerAttached = 'true';
    }
}

// Constants & Helpers
const MOD_DIR = "/data/adb/modules";
const NM_DATA = "/data/adb/nomount";
const NM_BIN = "/data/adb/modules/nomount/bin/nm";
const FILES = { disable: `${NM_DATA}/disable`, exclusions: `${NM_DATA}/.exclusion_list.json`, isolated: `${NM_DATA}/.block_isolated_uids`, theme: `${NM_DATA}/theme.json`, dump_rules: `${NM_DATA}/dump_rules` };
const shellQuote = (s) => "'" + String(s).replace(/'/g, "'\\''") + "'";
const APP_ICON_FALLBACK = "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0iIzgwODA4MCI+PHBhdGggZD0iTTEyIDJDNi40OCAyIDIgNi40OCAyIDEyczQuNDggMTAgMTAgMTAgMTAtNC40OCAxMC0xMFMxNy41MiAyIDEyIDJ6bTAgMThjLTQuNDEgMC04LTMuNTktOC04czMuNTktOCA4LTggOCAzLjU5IDggOC0zLjU5IDgtOCA4eiIvPjwvc3ZnPg==";
const viewLoadState = { 'view-home': false, 'view-modules': false, 'view-exclusions': false, 'view-options': false };

const delay = ms => new Promise(r => setTimeout(r, ms));

function el(tag, props, ...children) {
    const node = document.createElement(tag);
    if (props) for (const k in props) {
        const v = props[k];
        if (v == null || v === false) continue;
        if (k === 'class') node.className = v;
        else if (k === 'style' && typeof v === 'object') Object.assign(node.style, v);
        else if (k === 'dataset') Object.assign(node.dataset, v);
        else if (k === 'checked' || k === 'disabled') node[k] = !!v;
        else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v);
        else node.setAttribute(k, v);
    }
    for (const c of children.flat(Infinity)) {
        if (c == null || c === false) continue;
        node.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return node;
}

const renderTextState = (container, cls, text) => { container.className = cls; container.textContent = text; };
function renderEmptyState(container, face, text) {
    container.replaceChildren(
        el('div', { class: 'empty-list-placeholder empty-state' }, el('div', { class: 'empty-face' }, face), el('div', { class: 'empty-text' }, text)
        )
    );
}
function renderSkeletonList(container, count = 6, itemClass = '') {
    if (!container) return;
    const list = el('div', { class: 'skeleton-list' });
    for (let i = 0; i < count; i++) list.appendChild(el('div', { class: `skeleton-item ${itemClass}`.trim() }));
    container.replaceChildren(list);
}

// Icons
customElements.define('md-icon', class extends HTMLElement {});
const ICON_PATHS = {
    account_tree: 'M600-200v-40h-80q-33 0-56.5-23.5T440-320v-320h-80v40q0 33-23.5 56.5T280-520H160q-33 0-56.5-23.5T80-600v-160q0-33 23.5-56.5T160-840h120q33 0 56.5 23.5T360-760v40h240v-40q0-33 23.5-56.5T680-840h120q33 0 56.5 23.5T880-760v160q0 33-23.5 56.5T800-520H680q-33 0-56.5-23.5T600-600v-40h-80v320h80v-40q0-33 23.5-56.5T680-440h120q33 0 56.5 23.5T880-360v160q0 33-23.5 56.5T800-120H680q-33 0-56.5-23.5T600-200ZM160-760v160-160Zm520 400v160-160Zm0-400v160-160Zm0 160h120v-160H680v160Zm0 400h120v-160H680v160ZM160-600h120v-160H160v160Z',
    add: 'M440-440H240q-17 0-28.5-11.5T200-480q0-17 11.5-28.5T240-520h200v-200q0-17 11.5-28.5T480-760q17 0 28.5 11.5T520-720v200h200q17 0 28.5 11.5T760-480q0 17-11.5 28.5T720-440H520v200q0 17-11.5 28.5T480-200q-17 0-28.5-11.5T440-240v-200Z',
    arrow_drop_down: 'M480-360 280-560h400L480-360Z',
    check_circle: 'm424-408-86-86q-11-11-28-11t-28 11q-11 11-11 28t11 28l114 114q12 12 28 12t28-12l226-226q11-11 11-28t-11-28q-11-11-28-11t-28 11L424-408Zm56 328q-83 0-156-31.5T197-197q-54-54-85.5-127T80-480q0-83 31.5-156T197-763q54-54 127-85.5T480-880q83 0 156 31.5T763-763q54 54 85.5 127T880-480q0 83-31.5 156T763-197q-54 54-127 85.5T480-80Zm0-80q134 0 227-93t93-227q0-134-93-227t-227-93q-134 0-227 93t-93 227q0 134 93 227t227 93Zm0-320Z',
    close: 'M480-424 284-228q-11 11-28 11t-28-11q-11-11-11-28t11-28l196-196-196-196q-11-11-11-28t11-28q11-11 28-11t28 11l196 196 196-196q11-11 28-11t28 11q11 11 11 28t-11 28L536-480l196 196q11 11 11 28t-11 28q-11 11-28 11t-28-11L480-424Z',
    delete: 'M280-120q-33 0-56.5-23.5T200-200v-520q-17 0-28.5-11.5T160-760q0-17 11.5-28.5T200-800h160q0-17 11.5-28.5T400-840h160q17 0 28.5 11.5T600-800h160q17 0 28.5 11.5T800-760q0 17-11.5 28.5T760-720v520q0 33-23.5 56.5T680-120H280Zm400-600H280v520h400v-520ZM428.5-291.5Q440-303 440-320v-280q0-17-11.5-28.5T400-640q-17 0-28.5 11.5T360-600v280q0 17 11.5 28.5T400-280q17 0 28.5-11.5Zm160 0Q600-303 600-320v-280q0-17-11.5-28.5T560-640q-17 0-28.5 11.5T520-600v280q0 17 11.5 28.5T560-280q17 0 28.5-11.5ZM280-720v520-520Z',
    error: 'M508.5-291.5Q520-303 520-320t-11.5-28.5Q497-360 480-360t-28.5 11.5Q440-337 440-320t11.5 28.5Q463-280 480-280t28.5-11.5Zm0-160Q520-463 520-480v-160q0-17-11.5-28.5T480-680q-17 0-28.5 11.5T440-640v160q0 17 11.5 28.5T480-440q17 0 28.5-11.5ZM480-80q-83 0-156-31.5T197-197q-54-54-85.5-127T80-480q0-83 31.5-156T197-763q54-54 127-85.5T480-880q83 0 156 31.5T763-763q54 54 85.5 127T880-480q0 83-31.5 156T763-197q-54 54-127 85.5T480-80Zm0-80q134 0 227-93t93-227q0-134-93-227t-227-93q-134 0-227 93t-93 227q0 134 93 227t227 93Zm0-320Z',
    extension: 'M352-120H200q-33 0-56.5-23.5T120-200v-152q48 0 84-30.5t36-77.5q0-47-36-77.5T120-568v-152q0-33 23.5-56.5T200-800h160q0-42 29-71t71-29q42 0 71 29t29 71h160q33 0 56.5 23.5T800-720v160q42 0 71 29t29 71q0 42-29 71t-71 29v160q0 33-23.5 56.5T720-120H568q0-50-31.5-85T460-240q-45 0-76.5 35T352-120Zm-152-80h85q24-66 77-93t98-27q45 0 98 27t77 93h85v-240h80q8 0 14-6t6-14q0-8-6-14t-14-6h-80v-240H480v-80q0-8-6-14t-14-6q-8 0-14 6t-6 14v80H200v88q54 20 87 67t33 105q0 57-33 104t-87 68v88Zm260-260Z',
    filter_list: 'M440-240q-17 0-28.5-11.5T400-280q0-17 11.5-28.5T440-320h80q17 0 28.5 11.5T560-280q0 17-11.5 28.5T520-240h-80ZM280-440q-17 0-28.5-11.5T240-480q0-17 11.5-28.5T280-520h400q17 0 28.5 11.5T720-480q0 17-11.5 28.5T680-440H280ZM160-640q-17 0-28.5-11.5T120-680q0-17 11.5-28.5T160-720h640q17 0 28.5 11.5T840-680q0 17-11.5 28.5T800-640H160Z',
    home: 'M240-200h120v-200q0-17 11.5-28.5T400-440h160q17 0 28.5 11.5T600-400v200h120v-360L480-740 240-560v360Zm-80 0v-360q0-19 8.5-36t23.5-28l240-180q21-16 48-16t48 16l240 180q15 11 23.5 28t8.5 36v360q0 33-23.5 56.5T720-120H560q-17 0-28.5-11.5T520-160v-200h-80v200q0 17-11.5 28.5T400-120H240q-33 0-56.5-23.5T160-200Zm320-270Z',
    link_off: 'm770-302-60-62q40-11 65-42.5t25-73.5q0-50-35-85t-85-35H520v-80h160q83 0 141.5 58.5T880-480q0 57-29.5 105T770-302ZM634-440l-80-80h86v80h-6ZM792-56 56-792l56-56 736 736-56 56ZM440-280H280q-83 0-141.5-58.5T80-480q0-69 42-123t108-71l74 74h-24q-50 0-85 35t-35 85q0 50 35 85t85 35h160v80ZM320-440v-80h65l79 80H320Z',
    memory: 'M360-400v-160q0-17 11.5-28.5T400-600h160q17 0 28.5 11.5T600-560v160q0 17-11.5 28.5T560-360H400q-17 0-28.5-11.5T360-400Zm80-40h80v-80h-80v80Zm-80 280v-40h-80q-33 0-56.5-23.5T200-280v-80h-40q-17 0-28.5-11.5T120-400q0-17 11.5-28.5T160-440h40v-80h-40q-17 0-28.5-11.5T120-560q0-17 11.5-28.5T160-600h40v-80q0-33 23.5-56.5T280-760h80v-40q0-17 11.5-28.5T400-840q17 0 28.5 11.5T440-800v40h80v-40q0-17 11.5-28.5T560-840q17 0 28.5 11.5T600-800v40h80q33 0 56.5 23.5T760-680v80h40q17 0 28.5 11.5T840-560q0 17-11.5 28.5T800-520h-40v80h40q17 0 28.5 11.5T840-400q0 17-11.5 28.5T800-360h-40v80q0 33-23.5 56.5T680-200h-80v40q0 17-11.5 28.5T560-120q-17 0-28.5-11.5T520-160v-40h-80v40q0 17-11.5 28.5T400-120q-17 0-28.5-11.5T360-160Zm320-120v-400H280v400h400ZM480-480Z',
    refresh: 'M480-160q-134 0-227-93t-93-227q0-134 93-227t227-93q69 0 132 28.5T720-690v-70q0-17 11.5-28.5T760-800q17 0 28.5 11.5T800-760v200q0 17-11.5 28.5T760-520H560q-17 0-28.5-11.5T520-560q0-17 11.5-28.5T560-600h128q-32-56-87.5-88T480-720q-100 0-170 70t-70 170q0 100 70 170t170 70q68 0 124.5-34.5T692-367q8-14 22.5-19.5t29.5-.5q16 5 23 21t-1 30q-41 80-117 128t-169 48Z',
    search: 'M380-320q-109 0-184.5-75.5T120-580q0-109 75.5-184.5T380-840q109 0 184.5 75.5T640-580q0 44-14 83t-38 69l224 224q11 11 11 28t-11 28q-11 11-28 11t-28-11L532-372q-30 24-69 38t-83 14Zm0-80q75 0 127.5-52.5T560-580q0-75-52.5-127.5T380-760q-75 0-127.5 52.5T200-580q0 75 52.5 127.5T380-400Z',
    settings: 'M433-80q-27 0-46.5-18T363-142l-9-66q-13-5-24.5-12T307-235l-62 26q-25 11-50 2t-39-32l-47-82q-14-23-8-49t27-43l53-40q-1-7-1-13.5v-27q0-6.5 1-13.5l-53-40q-21-17-27-43t8-49l47-82q14-23 39-32t50 2l62 26q11-8 23-15t24-12l9-66q4-26 23.5-44t46.5-18h94q27 0 46.5 18t23.5 44l9 66q13 5 24.5 12t22.5 15l62-26q25-11 50-2t39 32l47 82q14 23 8 49t-27 43l-53 40q1 7 1 13.5v27q0 6.5-2 13.5l53 40q21 17 27 43t-8 49l-48 82q-14 23-39 32t-50-2l-60-26q-11 8-23 15t-24 12l-9 66q-4 26-23.5 44T527-80h-94Zm7-80h79l14-106q31-8 57.5-23.5T639-327l99 41 39-68-86-65q5-14 7-29.5t2-31.5q0-16-2-31.5t-7-29.5l86-65-39-68-99 42q-22-23-48.5-38.5T533-694l-13-106h-79l-14 106q-31 8-57.5 23.5T321-633l-99-41-39 68 86 64q-5 15-7 30t-2 32q0 16 2 31t7 30l-86 65 39 68 99-42q22 23 48.5 38.5T427-266l13 106Zm42-180q58 0 99-41t41-99q0-58-41-99t-99-41q-59 0-99.5 41T342-480q0 58 40.5 99t99.5 41Zm-2-140Z',
    settings_suggest: 'm697-696-56-26q-12-5-12-18t12-18l56-26 26-56q5-12 18-12t18 12l26 56 56 26q12 5 12 18t-12 18l-56 26-26 56q-5 12-18 12t-18-12l-26-56Zm92 308-49-23q-6-3-6-9t6-9l49-23 23-49q3-6 9-6t9 6l23 49 49 23q6 3 6 9t-6 9l-49 23-23 49q-3 6-9 6t-9-6l-23-49ZM336-80q-15 0-26-10t-13-25l-8-59q-7-3-15-8t-13-10l-55 24q-14 6-28.5 1.5T155-185L91-297q-8-14-4.5-28.5T102-349l47-35v-32l-47-35q-12-9-15.5-23.5T91-503l64-112q8-14 22.5-18.5T206-632l55 24q5-5 13-10t15-8l8-59q2-15 13-25t26-10h130q15 0 26 10t13 25l8 59q7 3 15 8t13 10l55-24q14-6 28.5-1.5T647-615l64 112q8 14 4.5 28.5T700-451l-47 35v32l47 35q12 9 15.5 23.5T711-297l-64 112q-8 14-22.5 18.5T596-168l-55-24q-5 5-13 10t-15 8l-8 59q-2 15-13 25t-26 10H336Zm150-235q35-35 35-85t-35-85q-35-35-85-35t-85 35q-35 35-35 85t35 85q35 35 85 35t85-35ZM371-160h60l8-72q29-8 49.5-20.5T529-286l66 30 28-50-58-44q8-23 8-50t-8-50l58-44-28-50-66 30q-20-21-40.5-33.5T439-568l-8-72h-60l-8 72q-29 8-49.5 20.5T273-514l-66-30-28 50 58 44q-8 23-8.5 50t8.5 50l-58 44 28 50 66-30q20 21 40.5 33.5T363-232l8 72Zm30-240Z',
    shield: 'M467-85q-6-1-12-3-135-45-215-166.5T160-516v-189q0-25 14.5-45t37.5-29l240-90q14-5 28-5t28 5l240 90q23 9 37.5 29t14.5 45v189q0 140-80 261.5T505-88q-6 2-12 3t-13 1q-7 0-13-1Zm13-79q104-33 172-132t68-220v-189l-240-90-240 90v189q0 121 68 220t172 132Zm0-316Z',
    smartphone: 'M680-920H280c-44 0-80 36-80 80v720c0 44 36 80 80 80h400c44 0 80-36 80-80v-720c0-44-36-80-80-80Zm0 720H280v-600h400v600Zm-120 80h-160v-40h160v40Z',
    edit: 'M200-200h57l391-391-57-57-391 391v57Zm-80 80v-170l528-527q12-11 26.5-17t30.5-6q16 0 31 6t26 18l55 56q12 11 17.5 26t5.5 30q0 16-5.5 30.5T817-647L290-120H120Zm640-584-56-56 56 56Zm-141 85-28-29 57 57-29-28Z',
    check: 'M382-240 154-468l57-57 171 171 367-367 57 57-424 424Z'
};

const FILLED_ICON_PATHS = {
    extension: 'M352-120H200q-33 0-56.5-23.5T120-200v-152q48 0 84-30.5t36-77.5q0-47-36-77.5T120-568v-152q0-33 23.5-56.5T200-800h160q0-42 29-71t71-29q42 0 71 29t29 71h160q33 0 56.5 23.5T800-720v160q42 0 71 29t29 71q0 42-29 71t-71 29v160q0 33-23.5 56.5T720-120H568q0-50-31.5-85T460-240q-45 0-76.5 35T352-120Z',
    home: 'M160-200v-360q0-19 8.5-36t23.5-28l240-180q21-16 48-16t48 16l240 180q15 11 23.5 28t8.5 36v360q0 33-23.5 56.5T720-120H600q-17 0-28.5-11.5T560-160v-200q0-17-11.5-28.5T520-400h-80q-17 0-28.5 11.5T400-360v200q0 17-11.5 28.5T360-120H240q-33 0-56.5-23.5T160-200Z',
    settings: 'M433-80q-27 0-46.5-18T363-142l-9-66q-13-5-24.5-12T307-235l-62 26q-25 11-50 2t-39-32l-47-82q-14-23-8-49t27-43l53-40q-1-7-1-13.5v-27q0-6.5 1-13.5l-53-40q-21-17-27-43t8-49l47-82q14-23 39-32t50 2l62 26q11-8 23-15t24-12l9-66q4-26 23.5-44t46.5-18h94q27 0 46.5 18t23.5 44l9 66q13 5 24.5 12t22.5 15l62-26q25-11 50-2t39 32l47 82q14 23 8 49t-27 43l-53 40q1 7 1 13.5v27q0 6.5-2 13.5l53 40q21 17 27 43t-8 49l-48 82q-14 23-39 32t-50-2l-60-26q-11 8-23 15t-24 12l-9 66q-4 26-23.5 44T527-80h-94Zm49-260q58 0 99-41t41-99q0-58-41-99t-99-41q-59 0-99.5 41T342-480q0 58 40.5 99t99.5 41Z',
    shield: 'M467-85q-6-1-12-3-135-45-215-166.5T160-516v-189q0-25 14.5-45t37.5-29l240-90q14-5 28-5t28 5l240 90q23 9 37.5 29t14.5 45v189q0 140-80 261.5T505-88q-6 2-12 3t-13 1q-7 0-13-1Z'
};

const SYRINGE_SVG = '<svg viewBox="0 0 48 48" aria-hidden="true" style="width:1.2em;height:1.2em;fill:currentColor;transform:scaleX(-1)"><path d="M45.4,10.3,37.7,2.6a2.1,2.1,0,0,0-2.9,0,2.1,2.1,0,0,0,0,2.8l2.5,2.5-3.4,3.4L28.5,5.8h0a2,2,0,1,0-2.8,2.9L9.9,24.4a6.3,6.3,0,0,0-1.7,5.2l1.1,6.3L4.6,40.6a1.9,1.9,0,0,0,0,2.8,1.9,1.9,0,0,0,2.8,0l4.7-4.7,6.3,1.1a6,6,0,0,0,5.2-1.7L39.4,22.3a2,2,0,1,0,2.9-2.7l-5.6-5.5,3.4-3.4,2.5,2.5a2,2,0,0,0,1.4.6A2.1,2.1,0,0,0,45.4,10.3Zm-24.6,25a2.3,2.3,0,0,1-1.8.5l-5.8-1-1-5.8a2.3,2.3,0,0,1,.5-1.8l2.6-2.5,3.2,3.2a2.1,2.1,0,0,0,2.9,0,1.9,1.9,0,0,0,0-2.8l-3.3-3.3,3.4-3.3,3.3,3.2a2,2,0,0,0,2.8-2.8l-3.3-3.3,4.2-4.1,8,8Z"/></svg>';

const svgCache = {};
function setIcon(icon, name, variant = 'outline') {
    if (!icon) return;
    if (icon.dataset.icon === name && icon.dataset.iconVariant === variant) return;

    const pathData = (variant === 'filled' ? FILLED_ICON_PATHS[name] : null) || ICON_PATHS[name];
    if (!pathData) return;

    const cacheKey = `${name}_${variant}`;
    let svgMarkup = svgCache[cacheKey];
    if (!svgMarkup) {
        svgMarkup = `<svg viewBox="0 -960 960 960" aria-hidden="true"><path d="${pathData}"/></svg>`;
        svgCache[cacheKey] = svgMarkup;
    }

    icon.dataset.icon = name;
    icon.dataset.iconVariant = variant;
    if (!icon.hasAttribute('aria-hidden')) icon.setAttribute('aria-hidden', 'true');
    icon.innerHTML = svgMarkup;
}

let cachedIconNodes = null;
function applyIcons() {
    if (!cachedIconNodes) cachedIconNodes = document.querySelectorAll('md-icon');
    cachedIconNodes.forEach(icon => {
        const name = icon.dataset.icon || (icon.textContent ? icon.textContent.trim() : null);
        if (name) setIcon(icon, name);
    });
}

const THEME_NAMES = { system: 'System', light: 'Light', dark: 'Dark', amoled: 'AMOLED' };
function renderThemePicker() {
    const wrapper = document.getElementById('theme-select-wrapper');
    const valueDisplay = document.getElementById('theme-select-value');
    const menu = document.getElementById('theme-select-menu');
    if (!wrapper || !valueDisplay || !menu) return;

    menu.replaceChildren();
    for (const t in THEME_NAMES) {
        const optionEl = document.createElement('div');
        optionEl.className = `custom-select-option ${t === activeTheme ? 'selected' : ''}`;
        const translatedName = translations[`theme_${t}`] || THEME_NAMES[t];
        optionEl.textContent = translatedName;
        if (t === activeTheme) valueDisplay.textContent = translatedName;

        optionEl.onclick = (e) => {
            e.stopPropagation();
            wrapper.classList.remove('open');
            if (t !== activeTheme) {
                activeTheme = t;
                localStorage.setItem('nm_theme', t);
                applyAppearance();
                renderThemePicker();
                if (typeof syncThemeToDisk === 'function') syncThemeToDisk();
            }
        };
        menu.appendChild(optionEl);
    }

    if (!wrapper.dataset.listenerAttached) {
        document.getElementById('theme-select-trigger').onclick = (e) => { 
            e.stopPropagation(); 
            document.querySelectorAll('.custom-select-wrapper.open').forEach(w => {
                if (w !== wrapper) w.classList.remove('open');
            });
            wrapper.classList.toggle('open'); 
        };
        document.addEventListener('click', () => wrapper.classList.remove('open'));
        wrapper.dataset.listenerAttached = 'true';
    }
}

let activeTheme = localStorage.getItem('nm_theme') || 'system';
let isMaterial = localStorage.getItem('nm_material') !== 'false';
let customColor = localStorage.getItem('nm_custom_color') || '#6750a4';
let useExpressivePalette = localStorage.getItem('nm_expressive') !== 'false';

function hexToHSL(hex) {
    let r = parseInt(hex.slice(1, 3), 16) / 255;
    let g = parseInt(hex.slice(3, 5), 16) / 255;
    let b = parseInt(hex.slice(5, 7), 16) / 255;
    let max = Math.max(r, g, b), min = Math.min(r, g, b);
    let h, s, l = (max + min) / 2;
    if (max === min) {
        h = s = 0;
    } else {
        let d = max - min;
        s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
        switch (max) {
            case r: h = (g - b) / d + (g < b ? 6 : 0); break;
            case g: h = (b - r) / d + 2; break;
            case b: h = (r - g) / d + 4; break;
        }
        h /= 6;
    }
    return { h: Math.round(h * 360), s: Math.round(s * 100), l: Math.round(l * 100) };
}

const _PALETTE_ROLES = {
    light: {
        primary:                ['primary', 40, 0.85],
        onPrimary:              ['primary', 100, 0.00],
        primaryContainer:       ['primary', 90, 0.60],
        onPrimaryContainer:     ['primary', 10, 0.80],
        secondaryContainer:     ['secondary', 30, 0.75],
        onSecondaryContainer:   ['secondary', 100, 0.90],
        tertiaryContainer:      ['tertiary', 35, 0.80],
        onTertiaryContainer:    ['tertiary', 100, 0.90],
        surface:                ['neutral', 96, 0.60],
        background:             ['neutral', 98, 0.60],
        surfaceContainer:       ['neutral', 94, 0.85],
        surfaceContainerHigh:   ['neutral', 92, 0.65],
        surfaceContainerHighest:['neutral', 90, 0.65],
        onSurface:              ['neutral', 10, 0.80],
        onSurfaceVariant:       ['neutralVariant', 30, 0.20],
        outline:                ['neutralVariant', 50, 0.24],
        error:                  ['error', 40, 0.85],
        onError:                ['error', 100, 0.00],
        errorContainer:         ['error', 90, 0.55],
        onErrorContainer:       ['error', 10, 0.75],
    },
    dark: {
        primary:                ['primary', 80, 0.55],
        onPrimary:              ['primary', 20, 0.65],
        primaryContainer:       ['primary', 30, 0.65],
        onPrimaryContainer:     ['primary', 80, 0.45],

        secondaryContainer:     ['secondary', 24, 0.50],
        onSecondaryContainer:   ['secondary', 80, 0.30],

        tertiaryContainer:      ['tertiary', 25, 0.60],
        onTertiaryContainer:    ['tertiary', 80, 0.30],

        surface:                ['neutral', 10, 0.60],
        background:             ['neutral', 6, 0.90],
        surfaceContainer:       ['neutral', 12, 0.60],
        surfaceContainerHigh:   ['neutral', 17, 0.60],
        surfaceContainerHighest:['neutral', 22, 0.60],
        onSurface:              ['neutral', 80, 0.06],
        onSurfaceVariant:       ['neutralVariant', 80, 0.16],
        outline:                ['neutralVariant', 60, 0.20],

        error:                  ['error', 75, 0.95],
        onError:                ['error', 20, 0.65],
        errorContainer:         ['error', 50, 0.95],
        onErrorContainer:       ['error', 60, 0.45],
    },
};

_PALETTE_ROLES.amoled = Object.assign({}, _PALETTE_ROLES.dark, {
    surface:                ['neutral', 4, 0.20],
    background:             ['neutral', 2, 0.20],
    surfaceContainer:       ['neutral', 8, 0.20],
    surfaceContainerHigh:   ['neutral', 12, 0.20],
    surfaceContainerHighest:['neutral', 16, 0.20],
});

const _PALETTE_HUES = {
    primary:        0,
    secondary:     -4,
    tertiary:        10,
    neutral:        8,
    neutralVariant: 8,
    error:          4,
};

const _NEUTRAL_HUES = {
    primary:        0,
    secondary:      0,
    tertiary:       0,
    neutral:        0,
    neutralVariant: 0,
    error:          4,
};

const hslToHex = (h, s, l) => {
    l /= 100;
    const a = s * Math.min(l, 1 - l) / 100;
    const f = n => {
        const k = (n + h / 30) % 12;
        const color = l - a * Math.max(Math.min(k - 3, 9 - k, 1), -1);
        return Math.round(255 * color).toString(16).padStart(2, '0');
    };
    return `#${f(0)}${f(8)}${f(4)}`;
};

function _tone(h, s, tone) {
    const t = tone / 100;
    const bell = Math.pow(Math.sin(Math.PI * t), t > 0.5 ? 0.35 : 0.55);
    const sat = Math.min(1, s * bell);
    return hslToHex(h * 360, sat * 100, tone);
}

function computePalette(seedHex, scheme) {
    const { h: seedH, s: seedS } = hexToHSL(seedHex);
    const seedHue = seedH / 360;
    const seedSat = seedS / 100;
    const roles = _PALETTE_ROLES[scheme] || _PALETTE_ROLES.light;
    const hues = useExpressivePalette ? _PALETTE_HUES : _NEUTRAL_HUES;

    const out = {};
    for (const [role, [palette, tone, chroma]] of Object.entries(roles)) {
        const hueOffset = hues[palette] ?? 0;
        const h = (palette === 'error') ? _PALETTE_HUES.error / 360 : (seedHue + hueOffset / 360 + 1) % 1;
        let s;
        if (palette === 'error') s = chroma;
        else if (palette === 'primary') s = seedSat * chroma;
        else if (!useExpressivePalette && (palette === 'neutral' || palette === 'neutralVariant')) s = 0;
        else if (!useExpressivePalette) s = seedSat * Math.min(chroma, 0.50);
        else s = seedSat * chroma;
        out['--md-sys-color-' + role.replace(/[A-Z]/g, c => '-' + c.toLowerCase())] =
            _tone(h, s, tone);
    }
    return out;
}

let _nmSeed = null, _nmSeedSource = null, _nmLastAppliedPrimary = null, _nmMqDark = null;
let _nmSystemProbeInFlight = false;
const NM_SEED_CACHE = 'nm_seed_cache';

function normalizeColor(v) {
    if (!v) return null;
    v = v.trim();
    if (/^#[0-9a-f]{8}$/i.test(v)) return v.slice(0, 7);
    if (/^#[0-9a-f]{6}$/i.test(v)) return v;
    if (/^#[0-9a-f]{3}$/i.test(v)) return '#' + v[1]+v[1] + v[2]+v[2] + v[3]+v[3];
    const m = v.match(/^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/);
    if (m) return '#' + [m[1], m[2], m[3]].map(n => parseInt(n).toString(16).padStart(2, '0')).join('');
    return null;
}

function isBaselineGray(hex) {
    const { s } = hexToHSL(hex);
    return s < 0.1;
}

function readThemePrimary() {
    const sources = [document.documentElement, document.body, document.querySelector('.root_layout')];
    for (const el of sources) {
        if (!el) continue;
        const cs = getComputedStyle(el);
        const p = normalizeColor(cs.getPropertyValue('--primary'));
        if (p && !isBaselineGray(p)) return p;

        const m3 = normalizeColor(cs.getPropertyValue('--md-sys-color-primary'));
        if (!m3 || isBaselineGray(m3) || m3.toLowerCase() === '#6750a4' || m3 === _nmLastAppliedPrimary) continue;
        return m3;
    }
    return null;
}

function setSeed(seed, source) {
    _nmSeed = seed;
    _nmSeedSource = source;
}

function cacheSeed(hex) {
    if (!hex) return;
    try { localStorage.setItem(NM_SEED_CACHE, hex); } catch {}
}
function readCachedSeed() {
    try {
        const c = localStorage.getItem(NM_SEED_CACHE);
        return (c && /^#[0-9a-f]{6}$/i.test(c)) ? c : null;
    } catch { return null; }
}

async function tryGetMonetSeedFromSystem() {
    try {
        const sdkOut = await exec('getprop ro.build.version.sdk 2>/dev/null');
        const sdk = parseInt(sdkOut.stdout.trim(), 10) || 0;
        if (sdk < 31) return null;

        const tryHex = (raw) => {
            if (!raw) return null;
            for (const m of raw.matchAll(/#([0-9a-f]{6}|[0-9a-f]{8})\b/gi)) {
                const s = m[1].toLowerCase();
                const hex = '#' + (s.length === 8 ? s.slice(-6) : s);
                if (isBaselineGray(hex) || hex === '#000000' || hex === '#ffffff') continue;
                return hex;
            }
            return null;
        };

        const scheme = resolveScheme();
        const darkMode = scheme === 'dark' || scheme === 'amoled';
        const tones = darkMode ? ['200', '300', '400', '500']
                                  : ['600', '700', '500', '400'];
        for (const tone of tones) {
            const { stdout, errno } = await exec(`cmd overlay lookup android android:color/system_accent1_${tone} 2>/dev/null`);
            if (errno !== 0 || !stdout) continue;
            const hex = tryHex(stdout);
            if (hex) return hex;
        }
    } catch { }
    return null;
}

function scheduleSystemProbe() {
    if (_nmSystemProbeInFlight) return;
    _nmSystemProbeInFlight = true;
    tryGetMonetSeedFromSystem().then(s => {
        _nmSystemProbeInFlight = false;
        if (s && _nmSeedSource === 'default') {
            setSeed(s, 'probe');
            cacheSeed(s);
            applyAppearance();
        }
    });
}

function getSeedColor() {
    if (!isMaterial) return customColor;
    if (_nmSeed) return _nmSeed;

    const live = readThemePrimary();
    if (live) {
        setSeed(live, 'manager');
        cacheSeed(live);
        return _nmSeed;
    }

    const cached = readCachedSeed();
    if (cached) {
        setSeed(cached, 'cache');
        return _nmSeed;
    }

    setSeed('#6750a4', 'default');
    scheduleSystemProbe();
    return _nmSeed;
}

function resolveScheme() {
    if (activeTheme === 'light') return 'light';
    if (activeTheme === 'dark')  return 'dark';
    if (activeTheme === 'amoled') return 'amoled';
    // 'system'
    return matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

function applyAppearance() {
    const root = document.documentElement;
    root.setAttribute('data-theme', activeTheme);
    root.setAttribute('data-material', isMaterial);

    const scheme = resolveScheme();
    root.setAttribute('data-scheme', scheme);

    const palette = computePalette(getSeedColor(), scheme);
    _nmLastAppliedPrimary = palette['--md-sys-color-primary'];

    for (const [name, value] of Object.entries(palette))
        root.style.setProperty(name, value);

    if (!isMaterial)
        root.style.setProperty('--nm-custom-color', customColor);
    else
        root.style.removeProperty('--nm-custom-color');

    if (!_nmMqDark) {
        _nmMqDark = matchMedia('(prefers-color-scheme: dark)');
        _nmMqDark.addEventListener('change', () => {
            if (activeTheme === 'system') {
                _nmSeed = null;
                applyAppearance();
            }
        });
    }

    const surfaceContainer = palette['--md-sys-color-surface-container'];
    if (surfaceContainer) {
        const r = parseInt(surfaceContainer.slice(1, 3), 16);
        const g = parseInt(surfaceContainer.slice(3, 5), 16);
        const b = parseInt(surfaceContainer.slice(5, 7), 16);
        const alpha = scheme === 'amoled' ? 0.80 : 0.75;
        root.style.setProperty('--nm-nav-background', `rgba(${r}, ${g}, ${b}, ${alpha})`);
    }
}
// Apply immediately to prevent flashes
applyAppearance();

let nmThemeDirty = false;
async function syncThemeToDisk() {
    nmThemeDirty = true;
    const config = { theme: activeTheme, material: isMaterial, color: customColor, expressive: useExpressivePalette, seed: _nmSeed || null };
    const jsonStr = JSON.stringify(config);
    const b64 = btoa(unescape(encodeURIComponent(jsonStr)));
    await exec(`mkdir -p ${NM_DATA} && echo "${b64}" | base64 -d > ${FILES.theme}.tmp && mv -f ${FILES.theme}.tmp ${FILES.theme}`);
}

async function restoreThemeFromDisk() {
    try {
        const { stdout, errno } = await exec(`cat ${FILES.theme} 2>/dev/null`);
        if (errno !== 0 || !stdout) return;

        let config;
        try { config = JSON.parse(stdout.trim()); } catch { return; }

        if (nmThemeDirty) return;
        if (!_nmSeed && typeof config.seed === 'string' && /^#[0-9a-f]{6}$/i.test(config.seed)) {
            _nmSeed = config.seed;
            applyAppearance();
        }

        const diskTheme = (config.theme && config.theme in THEME_NAMES) ? config.theme : activeTheme;
        const diskMaterial = config.material !== undefined ? Boolean(config.material) : isMaterial;
        const diskColor = (typeof config.color === 'string' && /^#[0-9a-f]{6}$/i.test(config.color)) ? config.color : customColor;
        const diskExpressive = config.expressive !== undefined ? Boolean(config.expressive) : useExpressivePalette;

        if (diskTheme === activeTheme && diskMaterial === isMaterial && diskColor === customColor && diskExpressive === useExpressivePalette) return;

        activeTheme = diskTheme;
        isMaterial = diskMaterial;
        customColor = diskColor;
        useExpressivePalette = diskExpressive;
        localStorage.setItem('nm_theme', activeTheme);
        localStorage.setItem('nm_material', isMaterial);
        localStorage.setItem('nm_custom_color', customColor);
        localStorage.setItem('nm_expressive', useExpressivePalette);

        applyAppearance();
        if (document.getElementById('theme-select-menu')) renderThemePicker();

        const swMat = document.querySelector('#setting-material input');
        const swExpressive = document.querySelector('#setting-expressive input');
        const customColCard = document.getElementById('custom-color-card');
        const colorIndicator = document.getElementById('custom-color-indicator');
        const matCard = swMat?.closest('.segment-card');
        const expressiveCard = swExpressive?.closest('.segment-card');

        if (swMat) swMat.checked = isMaterial;
        if (swExpressive) swExpressive.checked = useExpressivePalette;
        if (customColCard) customColCard.style.display = isMaterial ? 'none' : '';
        if (colorIndicator) colorIndicator.style.backgroundColor = customColor;
        // When custom color is hidden (material on), expressive is the visible last card.
        if (expressiveCard) {
            expressiveCard.style.borderEndStartRadius = isMaterial ? 'var(--nm-segment-outer-corner)' : '';
            expressiveCard.style.borderEndEndRadius = isMaterial ? 'var(--nm-segment-outer-corner)' : '';
        }
        if (matCard) {
            matCard.style.borderEndStartRadius = '';
            matCard.style.borderEndEndRadius = '';
        }
    } catch (e) {}
}

const homeUI = {};
function getHomeElements() {
    if (!homeUI.kernel) {
        homeUI.stats = document.getElementById('injection-stats');
        homeUI.moduleVersion = document.getElementById('module-version');
        homeUI.kernel = document.getElementById('kernel-version');
        homeUI.device = document.getElementById('device-model');
        homeUI.android = document.getElementById('android-ver');
        homeUI.statusTitle = document.getElementById('status-title');
        homeUI.statusLabel = document.getElementById('status-indicator');
        homeUI.statusCard = document.querySelector('.home-status-card');
        homeUI.statusIcon = document.getElementById('status-icon');
        homeUI.modeBadge = document.getElementById('nm-mode-badge');
    }
    return homeUI;
}

const UI = {};
let currentActiveViewId = 'view-home';
let currentActiveViewTitle = '';

let nmHistory = { level: 0, dialog: null, depth: 0 };
history.replaceState(nmHistory, '');

const nmDialogClosers = { presets: null, advanced: null };
function nmPush(state) {
    nmHistory = { level: state.level, dialog: state.dialog ?? null, depth: nmHistory.depth + 1 };
    history.pushState(nmHistory, '');
}
function nmReplace(state) {
    nmHistory = { level: state.level, dialog: state.dialog ?? null, depth: nmHistory.depth };
    history.replaceState(nmHistory, '');
}

window.addEventListener('popstate', (e) => {
    const prev = nmHistory;
    const next = e.state || { level: 0, dialog: null, depth: 0 };

    if (prev.dialog === 'advancedColor' && next.dialog !== 'advancedColor')
        nmDialogClosers.advanced?.();
    if (prev.dialog === 'colorPresets' && next.dialog !== 'colorPresets')
        nmDialogClosers.presets?.();
    if (prev.level === 3 && next.level < 3)
        closeUidModalFromHistory();
    if (prev.level === 2 && next.level < 2) {
        closeAppSelector(true);
        exitMultiSelectMode();
    }
    if (prev.level >= 1 && next.level === 0)
        switchToTab('view-home', false);

    nmHistory = next;
});

function switchToTab(target, pushToHistory = true) {
    if (!driverAvailable && (target === 'view-modules' || target === 'view-exclusions')) target = 'view-home';
    if (currentActiveViewId === target && document.getElementById(target)?.classList.contains('active')) return;

    const navItems = document.querySelectorAll('.nav-item');
    const views = document.querySelectorAll('.view-content');
    const fab = document.getElementById('fab-container');

    navItems.forEach(nav => {
        nav.classList.remove('active');
        const i = nav.querySelector('md-icon');
        if (i) setIcon(i, (i.dataset.icon || i.textContent.trim()), nav.dataset.target === target ? 'filled' : 'outline');
        if (nav.dataset.target === target) nav.classList.add('active');
    });

    views.forEach(v => v.classList.remove('active'));
    const targetView = document.getElementById(target);
    if (targetView) targetView.classList.add('active');

    currentActiveViewId = target;
    currentActiveViewTitle = targetView.querySelector('.header-title')?.textContent?.trim() || '';

    updateTopAppBar();
    if (fab) fab.classList.toggle('visible', target === 'view-exclusions');

    if (pushToHistory) {
        if (target === 'view-home') {
            if (nmHistory.depth > 0) history.go(-nmHistory.depth);
        } else {
            if (nmHistory.level === 0) nmPush({ level: 1 });
            else nmReplace({ level: 1 });
        }
    }

    if (!viewLoadState[target]) {
        viewLoadState[target] = true;
        if (target === 'view-home') loadHome();
        else if (target === 'view-modules') loadModules();
        else if (target === 'view-exclusions') loadExclusions();
        else if (target === 'view-options') loadOptions();
    }
}

async function detectDriver() {
    const { errno } = await exec(`${NM_BIN} version >/dev/null 2>&1`);
    return errno === 0;
}

function setDriverAvailable(available) {
    driverAvailable = !!available;
    document.body.classList.toggle('driver-ok', driverAvailable);
    const safeModeCard = document.querySelector('#setting-safemode')?.closest('.segment-card');
    if (safeModeCard) {
        const r = driverAvailable ? '' : 'var(--nm-segment-outer-corner)';
        safeModeCard.style.borderStartStartRadius = r;
        safeModeCard.style.borderStartEndRadius = r;
        safeModeCard.style.borderEndStartRadius = r;
        safeModeCard.style.borderEndEndRadius = r;
    }
    if (!driverAvailable) {
        const stats = getHomeElements().stats;
        if (stats) stats.textContent = translate('status_inactive');
        const active = document.querySelector('.view-content.active')?.id;
        if (active === 'view-modules' || active === 'view-exclusions') switchToTab('view-home', false);
        const fab = document.getElementById('fab-container');
        if (fab) fab.classList.remove('visible');
    }
}

function updateTopAppBar() {
    if (!UI.c) {
        UI.c = document.querySelector('.page-container');
        UI.bar = document.getElementById('top-app-bar');
        UI.title = document.getElementById('top-app-bar-title');
    }

    if (!['view-modules', 'view-exclusions', 'view-options'].includes(currentActiveViewId)) {
        if (UI.title.textContent !== '') UI.title.textContent = '';
        UI.bar.style.setProperty('--top-app-bar-opacity', '0');
        UI.bar.style.setProperty('--top-app-title-opacity', '0');
        UI.bar.classList.remove('visible', 'show-title');
        UI.bar.setAttribute('aria-hidden', 'true');
        return;
    }

    const scrollTop = UI.c.scrollTop;
    const titleOpacity = Math.max(0, Math.min(1, (scrollTop - 18) / 24));

    if (UI.title.textContent !== currentActiveViewTitle)
        UI.title.textContent = currentActiveViewTitle;

    UI.bar.style.setProperty('--top-app-bar-opacity', scrollTop > 0.5 ? '1' : '0');
    UI.bar.style.setProperty('--top-app-title-opacity', titleOpacity.toFixed(3));
    UI.bar.classList.toggle('visible', scrollTop > 0.5);
    UI.bar.classList.toggle('show-title', titleOpacity > 0);
    UI.bar.setAttribute('aria-hidden', titleOpacity > 0.5 ? 'false' : 'true');
}

function initNavigation() {
    const navItems = document.querySelectorAll('.nav-item');
    navItems.forEach(item => {
        const iconEl = item.querySelector('md-icon');
        if (iconEl) {
            const iconName = iconEl.dataset.icon || iconEl.textContent.trim();
            setIcon(iconEl, iconName, item.classList.contains('active') ? 'filled' : 'outline');
        }
        item.addEventListener('click', () => switchToTab(item.dataset.target, true));
    });
}

// Home
async function loadHome(readModuleInfo = readModules) {
    const cachedHome = localStorage.getItem('nm_home_cache');
    if (cachedHome) {
        try { applyHomeData(JSON.parse(cachedHome)); } catch (e) { console.error("Error loading cache:", e); }
    }

    const script = `
        uname -r; echo "|||"
        model=$(getprop ro.product.vendor.model)
        [ -n "$model" ] || model=$(getprop ro.product.model)
        printf '%s\\n' "$model"; echo "|||"
        getprop ro.build.version.release; echo "|||"
        getprop ro.build.version.sdk; echo "|||"
        sed -n 's/^version=\\([^=]*\\).*/\\1/p' ${MOD_DIR}/nomount/module.prop; echo "|||"
        ${NM_BIN} version; driver_status=$?; echo "|||"
        if [ "$driver_status" -eq 0 ]; then lsmod | grep -q nomount && echo lkm || echo built-in; fi
    `;

    try {
        await Promise.all([
            exec(script).then(({ stdout }) => {
                const parts = stdout.split('|||').map(s => s.trim());
                const unk = translate('unknown_value');
                const raw = parts.slice(0, 6);
                const kVer = raw[0] || unk,
                      model = raw[1] || unk,
                      aRel = raw[2] || unk,
                      aSdk = raw[3] || unk,
                      mVer = raw[4] || unk,
                      dVer = raw[5] || unk;

                const nmMode = (parts[6] || '').toLowerCase();
                const homeData = {
                    kernelVer: kVer, deviceModel: model,
                    androidInfo: `Android ${aRel} (API ${aSdk})`,
                    driverVersion: `${dVer}`,
                    moduleVersion: `${mVer}`,
                    active: !!dVer && dVer !== unk,
                    nmMode
                };

                requestAnimationFrame(() => {
                    applyHomeData(homeData);
                    localStorage.setItem('nm_home_cache', JSON.stringify(homeData));
                });
            }),
            readModuleInfo().then(modules => {
                moduleInfoCache = modules;
                updateHomeStats();
            })
        ]);
    } catch (e) { console.error("Delayed Home update error:", e); }
}

function updateHomeStats() {
    const stats = getHomeElements().stats;
    if (!stats) return;
    if (!driverAvailable) {
        stats.textContent = translate('status_inactive');
        return;
    }
    const count = moduleInfoCache.filter(m => m.fileCount > 0).length;
    stats.textContent = count === 1 ? translate('module_injected_count') : translate('modules_injected_count', { count });
}

function applyHomeData(data) {
    const el = getHomeElements();
    if (el.kernel) el.kernel.textContent = data.kernelVer || translate('unknown_value');
    if (el.device) el.device.textContent = data.deviceModel || translate('unknown_value');
    if (el.android) el.android.textContent = data.androidInfo || translate('unknown_value');
    if (el.moduleVersion) el.moduleVersion.textContent = translate('status_version', {
        version: (data.moduleVersion || translate('unknown_value')).replace(/^v(?=\d)/i, '')
    });
    if (el.statusLabel) el.statusLabel.textContent = translate('status_version', {
        version: (data.driverVersion || translate('unknown_value')).replace(/^v(?=\d)/i, '')
    });

    if (el.statusTitle) el.statusTitle.textContent = translate(data.active ? 'status_active' : 'status_inactive');
    [el.statusLabel, el.statusCard].forEach(e => {
        if (e) { e.classList.toggle('active', data.active); e.classList.toggle('inactive', !data.active); }
    });
    if (el.statusIcon) {
        el.statusIcon.classList.toggle('inactive', !data.active);
        setIcon(el.statusIcon, data.active ? 'check_circle' : 'error', 'outline');
    }

    if (el.modeBadge) {
        el.modeBadge.textContent = data.nmMode === 'lkm' ? translate('mode_lkm') : data.nmMode === 'built-in' ? translate('mode_builtin') : '';
    }
}

// Modules
let currentRenderId = 0;
let moduleInfoCache = [];

const externalSnapshots = new Map();

async function readModules(onlyMods = null) {
    const filter = onlyMods && onlyMods.length ? ` --only=${shellQuote(onlyMods.join(','))}` : '';
    const { errno, stdout, stderr } = await exec(`${NM_BIN} module list --json${filter}`);
    if (errno) throw new Error(stderr || 'Failed to read modules');

    const data = JSON.parse(stdout);
    const modules = [];
    for (const m of data.mods) {
        const external = !m.hasInjectable && (m.fileCount > 0 || externalSnapshots.has(m.modId));
        if (!m.hasInjectable && !external) continue;
        modules.push({
            modId: m.modId,
            realName: m.realName,
            disable: m.disable,
            skipMount: m.skipMount,
            fileCount: m.fileCount,
            hasInjectable: !!m.hasInjectable,
            external,
        });
    }

    for (const mod of modules) {
        const { fileCount, disable, skipMount } = mod;
        mod.statusKey = fileCount > 0
            ? ((disable || skipMount) ? 'status_loaded' : 'status_active')
            : (disable ? 'status_disabled' : (skipMount ? 'status_skipped' : 'status_inactive'));
    }
    return modules;
}

function buildModuleCard({ modId, realName, disable, skipMount, fileCount, statusKey, external }) {
    const isLoaded = fileCount > 0;
    const syringeIcon = el('md-icon', { dataset: { icon: 'syringe' } });
    syringeIcon.innerHTML = SYRINGE_SVG;
    const filesChip = el('span', { class: 'files-chip md-chip', style: { display: fileCount > 0 ? '' : 'none' } },
        syringeIcon,
        el('span', { class: 'files-count-text' }, fileCount > 0 ? translate('modules_injected_files', { count: fileCount }) : '')
    );

    return el('div', { class: 'card module-card', dataset: { moduleId: modId, external: external ? '1' : '' } },
        el('div', { class: 'module-header' },
            el('div', { class: 'module-info' },
                el('h3', {}, realName || modId),
                el('div', { class: 'module-chips' },
                    el('span', { class: `status-chip md-chip status-${statusKey.replace('status_', '')}` }, translate(statusKey)),
                    external ? el('span', { class: 'md-chip external-chip' }, translate('modules_external')) : null,
                    filesChip
                )
            ),
            external ? null : el('label', { class: 'custom-switch' },
                el('input', { type: 'checkbox', class: 'switch-input', 'aria-label': 'Toggle module', checked: !disable }),
                el('span', { class: 'switch-track' },
                    el('span', { class: 'switch-thumb' })
                )
            )
        ),
        el('div', { class: 'module-divider' }),
        el('div', { class: 'module-extension' },
            external ? null : el('button', { class: `btn-skip-action ${skipMount ? 'unskip' : ''}` },
                el('span', {}, translate(skipMount ? 'modules_unskip' : 'modules_skip'))
            ),
            el('button', { class: `btn-hot-action ${isLoaded ? 'unload' : ''}` },
                el('span', {}, translate(isLoaded ? 'modules_hot_unload' : 'modules_hot_load'))
            )
        )
    );
}

async function loadModules(readModuleInfo = readModules) {
    const listContainer = document.getElementById('modules-list');
    if (!listContainer) return;
    listContainer.classList.add('list');
    const renderId = ++currentRenderId;

    try {
        const moduleInfo = await readModuleInfo();
        if (renderId !== currentRenderId) return;
        moduleInfoCache = moduleInfo;
        updateHomeStats();
        if (moduleInfo.length === 0) {
            renderEmptyState(listContainer, '(._.)', translate('no_modules_found'));
            return;
        }
        const frag = document.createDocumentFragment();
        for (const mod of moduleInfo) frag.appendChild(buildModuleCard(mod));
        listContainer.replaceChildren(frag);
    } catch (e) {
        renderTextState(listContainer, 'error-message', `Error: ${e.message}`);
        viewLoadState['view-modules'] = false;
    }
}

let initialModulesPromise;
const readInitialModules = () => initialModulesPromise ||= readModules().catch(e => { initialModulesPromise = null; throw e; });
readInitialModules();

function ruleUidArgs(r) {
    const a = [];
    if (r.default) {
        a.push('--uid-range', '0-0');
    } else if (r.uid !== undefined && r.uid_end !== undefined) {
        if (r.uid === r.uid_end) a.push('--uid', String(r.uid));
        else a.push('--uid-range', `${r.uid}-${r.uid_end}`);
    } else if (r.uid !== undefined) {
        a.push('--uid', String(r.uid));
    }
    if (r.deny_start !== undefined && r.deny_end !== undefined) {
        a.push('--uid-excluded', `${r.deny_start}-${r.deny_end}`);
    }
    return a;
}

function ruleAddCmd(r) {
    const a = [];
    if (r.whiteout) a.push('--whiteout');
    if (r.opaque) a.push('--opaque');
    a.push(...ruleUidArgs(r));
    a.push(shellQuote(r.virtual));
    if (!r.whiteout && r.real) a.push(shellQuote(r.real));
    return `${NM_BIN} rule add ${a.join(' ')}`;
}

function ruleDelCmd(r) {
    const a = [...ruleUidArgs(r), shellQuote(r.virtual)];
    return `${NM_BIN} rule del ${a.join(' ')}`;
}

async function getExternalRules(modId) {
    const { errno, stdout, stderr } = await exec(`${NM_BIN} rule list --json --mod=${shellQuote(modId)}`);
    if (errno) throw new Error(stderr || 'Failed to read module rules');
    return JSON.parse(stdout);
}

async function unloadExternalModule(modId) {
    const rules = await getExternalRules(modId);
    if (!rules.length) throw new Error('No active rules found for this module');
    externalSnapshots.set(modId, rules);
    for (const r of rules) {
        const { errno, stderr } = await exec(ruleDelCmd(r));
        if (errno) throw new Error(stderr || `Failed to remove rule: ${r.virtual}`);
    }
}

async function loadExternalModule(modId) {
    const rules = externalSnapshots.get(modId);
    if (!rules || !rules.length) throw new Error('No saved rules for this module (reload lost the snapshot)');
    for (const r of rules) {
        const { errno, stderr } = await exec(ruleAddCmd(r));
        if (errno) throw new Error(stderr || `Failed to add rule: ${r.virtual}`);
    }
}

async function loadModule(modId) {
    const modPath = `${MOD_DIR}/${modId}`;
    const { stderr } = await exec(`${NM_BIN} module load ${shellQuote(modPath)}`);
    const m = (stderr || '').match(/nm_load_status=(\d+)/);
    if (!m) throw new Error('load did not report status');
    if (parseInt(m[1], 10) !== 0) throw new Error(stderr || `load failed (status ${m[1]})`);
}

async function unloadModule(modId) {
    const modPath = `${MOD_DIR}/${modId}`;
    const { stderr } = await exec(`${NM_BIN} module unload ${shellQuote(modPath)}`);
    const m = (stderr || '').match(/nm_unload_status=(\d+)/);
    if (!m) throw new Error('unload did not report status');
    if (parseInt(m[1], 10) !== 0) throw new Error(stderr || `unload failed (status ${m[1]})`);
}

// Apps & Exclusions
let allAppsCache = [], showSystemApps = localStorage.getItem('nm_show_system_apps') === 'true', appLoadingPromise = null, appListRenderIndex = 0,
    currentlyDisplayedApps = [], listObserver = null, filterTimeout, exclusionsLoadId = 0,
    isMultiSelectMode = false, selectedAppsMap = new Map();

async function readExclusionsJson() {
    try {
        const { stdout } = await exec(`cat ${FILES.exclusions} 2>/dev/null || echo "[]"`);
        return parseExclusionsJson(stdout);
    } catch (e) { return []; }
}

function parseExclusionsJson(text) {
    try {
        const parsed = JSON.parse(text.trim());
        return Array.isArray(parsed) ? parsed : [];
    } catch (e) { return []; }
}

async function writeExclusionsJson(dataArray) {
    const jsonStr = JSON.stringify(dataArray);
    const b64 = btoa(unescape(encodeURIComponent(jsonStr))); 
    const cmd = `mkdir -p ${NM_DATA} && echo "${b64}" | base64 -d > ${FILES.exclusions}.tmp && mv -f ${FILES.exclusions}.tmp ${FILES.exclusions}`;
    return await exec(cmd);
}

function buildExclusionCard(uid, app) {
    const label = app ? app.label : `UID: ${uid}`;
    const pkg = app ? app.pkg : 'System/Unknown';
    const userId = Math.floor(Number(uid) / 100000);
    const deleteIcon = el('md-icon');
    setIcon(deleteIcon, 'delete', 'outline');

    return el('div', { class: 'card setting-item', dataset: { uid, label } },
        el('div', { class: 'exclusion-app' },
            el('img', { class: 'app-icon-img', src: `ksu://icon/${pkg}` }),
            el('div', { class: 'setting-text' },
                el('h3', {}, label, userId !== 0 ? [' ', el('span', { class: 'system-chip' }, `User ${userId}`)] : null),
                el('p', {}, pkg)
            )
        ),
        el('md-icon-button', { class: 'btn-delete', 'aria-label': 'Remove exclusion' }, deleteIcon)
    );
}

const NM_STATE_SEP = '<<<NMSTATE>>>';
let uiStatePromise = null;

function readUiState() {
    if (!uiStatePromise) {
        const clear = () => { uiStatePromise = null; };
        uiStatePromise = (async () => {
            const { stdout } = await exec(
                `${NM_BIN} uid list 2>/dev/null || echo "[]"; echo "${NM_STATE_SEP}"; ` +
                `[ -f "${FILES.disable}" ] && echo yes || echo no; echo "${NM_STATE_SEP}"; ` +
                `[ -f "${FILES.dump_rules}" ] && echo yes || echo no; echo "${NM_STATE_SEP}"; ` +
                `${NM_BIN} uid block_isolated 2>/dev/null; echo "${NM_STATE_SEP}"; ` +
                `cat "${FILES.exclusions}" 2>/dev/null || echo "[]"`);
            const parts = stdout.split(NM_STATE_SEP);
            return {
                uids: parts[0].trim(),
                safeMode: parts[1].trim() === 'yes',
                dumpRules: parts[2].trim() === 'yes',
                isolated: parts[3].trim(),
                exclusions: parts.slice(4).join(NM_STATE_SEP).trim(),
            };
        })();
        uiStatePromise.then(clear, clear);
    }
    return uiStatePromise;
}

async function loadExclusions() {
    const listContainer = document.getElementById('exclusions-list');
    if (!listContainer) return;
    listContainer.classList.add('list');
    const loadId = ++exclusionsLoadId;

    try {
        const state = await readUiState();
        let blockedUids = [];
        try {
            const parsed = JSON.parse(state.uids);
            if (Array.isArray(parsed)) blockedUids = parsed.map(String);
        } catch (e) { console.warn("No UIDs found or parse error"); }

        const savedData = parseExclusionsJson(state.exclusions);
        const appsMap = new Map(savedData.map(app => [String(app.uid), app]));

        requestAnimationFrame(() => {
            if (loadId !== exclusionsLoadId) return;
            if (blockedUids.length === 0) {
                renderEmptyState(listContainer, '(._.)', translate('no_exclusions_yet'));
                return;
            }
            const frag = document.createDocumentFragment();
            for (const uid of blockedUids) frag.appendChild(buildExclusionCard(uid, appsMap.get(uid)));
            listContainer.replaceChildren(frag);
        });
    } catch (e) {
        renderTextState(listContainer, 'error-message', translate('error_loading_exclusions'));
        showToast(translate('error_loading_exclusions'));
        viewLoadState['view-exclusions'] = false;
    }
}

// uses pm to resolve app UID
async function getRealUidEntries() {
    // entries: packageName -> [{ uid, userId }, ...]
    const entries = new Map();

    const { stdout: usersOut } = await exec('pm list users 2>/dev/null');
    let userIds = [...usersOut.matchAll(/UserInfo\{(\d+):/g)].map(m => m[1]);
    if (userIds.length === 0) userIds = ['0'];

    const results = await Promise.all(userIds.map(userId =>
        exec(`pm list packages -U --user ${userId} 2>/dev/null`)));
    results.forEach(({ stdout }, i) => {
        const userId = userIds[i];
        for (const line of stdout.split('\n')) {
            const m = line.match(/^package:(\S+)\s+uid:(\d+)/);
            if (!m) continue;
            const [, pkgName, uid] = m;
            if (!entries.has(pkgName)) entries.set(pkgName, []);
            entries.get(pkgName).push({ uid, userId });
        }
    });
    return entries;
}

const NM_APPS_CACHE_TTL = 300000;

function readAppsCache() {
    try {
        const raw = localStorage.getItem('nm_apps_cache');
        if (!raw) return null;
        const apps = JSON.parse(raw);
        if (!Array.isArray(apps)) return null;
        const ts = parseInt(localStorage.getItem('nm_apps_cache_ts') || '0', 10) || 0;
        return { apps, fresh: Date.now() - ts < NM_APPS_CACHE_TTL };
    } catch (e) {
        console.warn("Failed to load apps from LocalStorage", e);
        return null;
    }
}

function ksuPm() {
    return (typeof ksu !== 'undefined' && typeof ksu.pm === 'function') ? ksu.pm() : null;
}

async function listAppEntries() {
    const pm = ksuPm();
    if (pm && typeof pm.listPackages === 'function' && typeof pm.getPackagesInfo === 'function') {
        try {
            const pkgs = JSON.parse(pm.listPackages('all') || '[]');
            if (Array.isArray(pkgs) && pkgs.length > 0) {
                const out = [];
                for (let i = 0; i < pkgs.length; i += 200) {
                    const info = JSON.parse(pm.getPackagesInfo(JSON.stringify(pkgs.slice(i, i + 200))) || '[]');
                    if (Array.isArray(info)) {
                        for (const app of info) {
                            if (app && !app.error) out.push(app);
                        }
                    }
                    if (i + 200 < pkgs.length) await delay(0);
                }
                if (out.length) return out;
            }
        } catch (e) {
            console.warn('ksu.pm package scan failed, falling back to legacy scan', e);
        }
    }

    let pkgsRaw = ksu.listPackages('all');
    let retries = 6;
    while ((!pkgsRaw || pkgsRaw === '[]' || pkgsRaw === '') && retries > 0) {
        await delay(500);
        pkgsRaw = ksu.listPackages('all');
        retries--;
    }
    if (!pkgsRaw || pkgsRaw === '[]' || pkgsRaw === '') return null;

    const pkgs = JSON.parse(pkgsRaw);
    const tempCache = [];
    for (let i = 0; i < pkgs.length; i += 200) {
        const chunkInfo = ksu.getPackagesInfo(JSON.stringify(pkgs.slice(i, i + 200)));
        if (chunkInfo) tempCache.push(...JSON.parse(chunkInfo));
        if (i + 200 < pkgs.length) await delay(0);
    }

    // legacy fallback: pm shell resolves per-user UIDs/clones
    const uidEntries = await getRealUidEntries();
    const seenPkg = new Set();
    const expanded = [];
    for (const app of tempCache) {
        if (seenPkg.has(app.packageName)) continue;
        seenPkg.add(app.packageName);

        const instances = uidEntries.get(app.packageName);
        if (!instances || instances.length === 0) { expanded.push(app); continue; }
        for (const { uid, userId } of instances) {
            expanded.push({ ...app, uid, userId, isClone: userId !== '0' });
        }
    }
    return expanded;
}

function refreshAppsCache() {
    if (appLoadingPromise) return appLoadingPromise;
    appLoadingPromise = (async () => {
        try {
            let ksuWait = 10;
            while ((typeof ksu === 'undefined' || (!ksu.listPackages && !ksu.pm)) && ksuWait > 0) {
                await delay(200); ksuWait--;
            }
            if (typeof ksu === 'undefined' || (!ksu.listPackages && !ksu.pm)) throw new Error("KSU interface not ready");

            const entries = await listAppEntries();
            if (!entries) return;

            allAppsCache = entries.map(app => {
                const uid = String(app.uid);
                const userId = app.userId ?? String(Math.floor(Number(uid) / 100000));
                return {
                    uid,
                    packageName: app.packageName,
                    appLabel: app.appLabel || app.packageName,
                    isSystem: Boolean(app.isSystem),
                    isClone: Boolean(app.isClone) || String(userId) !== '0',
                    userId: String(userId),
                    _search: (app.appLabel || app.packageName).toLowerCase() + app.packageName.toLowerCase()
                };
            }).sort((a, b) => a.appLabel < b.appLabel ? -1 : (a.appLabel > b.appLabel ? 1 : 0));

            try {
                localStorage.setItem('nm_apps_cache', JSON.stringify(allAppsCache));
                localStorage.setItem('nm_apps_cache_ts', String(Date.now()));
            } catch (e) {
                console.warn("Failed to save apps cache to LocalStorage. Data might be too large.", e);
            }

            renderAppsIfOpen();
        } catch (e) {
            console.error("Error in ensureAppsCache:", e);
            if (!allAppsCache.length) {
                const fb = readAppsCache();
                if (fb) allAppsCache = fb.apps;
            }
        } finally { 
            appLoadingPromise = null; 
        }
    })();
    return appLoadingPromise;
}

async function ensureAppsCache(force = false) {
    if (!force && allAppsCache.length > 0) return;

    if (!force) {
        const cached = readAppsCache();
        if (cached) {
            allAppsCache = cached.apps;
            if (cached.fresh) return;
            refreshAppsCache();
            return;
        }
    }

    if (appLoadingPromise) {
        await appLoadingPromise;
        if (!force || allAppsCache.length > 0) return;
    }

    await refreshAppsCache();
}

function renderAppsIfOpen() {
    const modal = document.getElementById('app-selector-modal');
    if (!modal?.classList.contains('active')) return;
    const search = document.getElementById('app-search-input');
    renderFilteredApps(search ? search.value : '');
}

function closeAppSelector(fromHistory = false) {
    const modal = document.getElementById('app-selector-modal');
    const content = modal?.querySelector('.modal-content');
    if (modal) modal.style.removeProperty('pointer-events');
    modal?.classList.remove('active');
    if (content) {
        content.classList.remove('viewport-locked');
        content.style.removeProperty('--app-selector-top');
        content.style.removeProperty('--app-selector-height');
        content.style.removeProperty('transform');
        content.style.removeProperty('transition');
    }
    if (listObserver) listObserver.disconnect();
    if (!fromHistory && nmHistory.level >= 2) history.back();
}

async function openAppSelector() {
    const modal = document.getElementById('app-selector-modal'), 
          container = document.getElementById('app-list-container'), 
          searchInput = document.getElementById('app-search-input');
    const switchWrapper = document.getElementById('switch-system-apps');
    const sysSwitch = switchWrapper ? (switchWrapper.tagName === 'INPUT' ? switchWrapper : switchWrapper.querySelector('input')) : null;
    if (!modal) return;

    const content = modal.querySelector('.modal-content');
    modal.style.removeProperty('pointer-events');
    content.style.removeProperty('transform');
    content.style.removeProperty('transition');
    const viewportHeight = document.documentElement.clientHeight;
    content.style.setProperty('--app-selector-top', `${Math.round(viewportHeight * 0.1)}px`);
    content.style.setProperty('--app-selector-height', `${Math.round(viewportHeight * 0.9)}px`);
    content.classList.add('viewport-locked');
    modal.classList.add('active');

    if (nmHistory.level < 2) nmPush({ level: 2 });
    if (listObserver) listObserver.disconnect();
    document.getElementById('filter-menu').classList.remove('active'); 
    const btnFilter = document.getElementById('btn-filter-toggle');
    if (btnFilter) { btnFilter.classList.remove('active'); btnFilter.setAttribute('aria-pressed', 'false'); }
    searchInput.value = '';
    if (sysSwitch) sysSwitch.checked = showSystemApps;

    listObserver = new IntersectionObserver((entries) => {
        if (entries[0].isIntersecting) renderNextAppBatch();
    }, { root: container, rootMargin: '400px' });

    const bindHandlers = () => {
        if (modal.dataset.handlersBound) return;
        searchInput.oninput = (e) => filterAndRender(e.target.value);
        const btnFilter = document.getElementById('btn-filter-toggle');
        btnFilter.onclick = () => {
            const on = document.getElementById('filter-menu').classList.toggle('active');
            btnFilter.classList.toggle('active', on);
            btnFilter.setAttribute('aria-pressed', on ? 'true' : 'false');
        };
        if (sysSwitch) sysSwitch.onchange = (e) => { 
            showSystemApps = e.target.checked;
            localStorage.setItem('nm_show_system_apps', showSystemApps);
            filterAndRender(searchInput.value);
        };

        const header = modal.querySelector('.modal-header');
        let startY = 0, dy = 0, dragging = false;
        header.onpointerdown = (e) => {
            if (e.target.closest('#btn-close-modal')) return;
            startY = e.clientY; dy = 0; dragging = true;
            content.style.transition = 'none';
            header.setPointerCapture?.(e.pointerId);
        };
        header.onpointermove = (e) => {
            if (!dragging) return;
            dy = Math.max(0, e.clientY - startY);
            content.style.transform = `translate3d(0, ${dy}px, 0)`;
        };
        const endDrag = () => {
            if (!dragging) return;
            dragging = false;
            if (dy > 120) {
                modal.style.pointerEvents = 'none';
                content.style.transition = 'transform 200ms cubic-bezier(0.2, 0, 0, 1)';
                content.style.transform = `translate3d(0, ${window.innerHeight}px, 0)`;
                setTimeout(() => {
                    if (modal.style.pointerEvents === 'none') closeAppSelector();
                }, 180);
            } else {
                content.style.transition = 'transform 200ms cubic-bezier(0.2, 0, 0, 1)';
                content.style.transform = '';
                setTimeout(() => { if (content) content.style.removeProperty('transition'); }, 210);
            }
            dy = 0;
        };
        header.onpointerup = endDrag;
        header.onpointercancel = endDrag;

        modal.dataset.handlersBound = '1';
    };

    if (allAppsCache.length > 0) {
        renderFilteredApps('');
        bindHandlers();
        return;
    }

    renderSkeletonList(container, 8);
    await delay(0);
    try {
        await ensureAppsCache();
        renderFilteredApps('');
        bindHandlers();
    } catch (e) { 
        renderTextState(container, 'error-message', `${translate('load_failed') || 'Failed'}`); 
    }
}

function renderFilteredApps(searchTerm = '') {
    const container = document.getElementById('app-list-container');
    container.classList.add('app-list');
    const term = searchTerm.toLowerCase();
    currentlyDisplayedApps = allAppsCache.filter(app => app._search.includes(term) && (showSystemApps || !app.isSystem));
    container.replaceChildren();
    container.scrollTop = 0;
    appListRenderIndex = 0;
    renderNextAppBatch();
}

function filterAndRender(searchTerm = '') {
    return new Promise(resolve => {
        clearTimeout(filterTimeout);
        filterTimeout = setTimeout(() => {
            renderFilteredApps(searchTerm);
            resolve();
        }, 200);
    });
}

function renderNextAppBatch() {
    const container = document.getElementById('app-list-container');
    const batch = currentlyDisplayedApps.slice(appListRenderIndex, appListRenderIndex + 25);

    if (batch.length === 0) {
        if (listObserver) listObserver.disconnect();
        if (appListRenderIndex === 0) renderEmptyState(container, '(._.)', translate('no_apps_found'));
        return;
    }

    const frag = document.createDocumentFragment();
    for (const app of batch) {
        const meta = el('div', { class: 'app-meta' },
            el('div', { class: 'uid-label' }, `UID: ${app.uid}`),
            app.isSystem ? el('span', { class: 'system-chip' }, 'SYS') : null,
            app.isClone ? el('span', { class: 'system-chip' }, `User ${app.userId}`) : null
        );
        frag.appendChild(el('div', {
            class: `app-item segment-card${selectedAppsMap.has(app.uid) ? ' selected' : ''}`,
            dataset: { uid: String(app.uid), label: app.appLabel, pkg: app.packageName },
        },
            el('img', { class: 'app-icon-img', src: `ksu://icon/${app.packageName}`, loading: 'lazy', decoding: 'async', fetchpriority: 'low' }),
            el('div', { class: 'app-details' }, el('div', { class: 'app-name' }, app.appLabel), el('div', { class: 'app-pkg' }, app.packageName)),
            meta
        ));
    }
    const last = frag.lastChild;
    container.appendChild(frag);
    appListRenderIndex += batch.length;
    if (listObserver && last) listObserver.observe(last);
}

async function removeExclusion(uid, name, domItem) {
    showToast(translate('unblocking_name', { name }));
    try {
        const unblockResult = await exec(`${NM_BIN} uid del ${uid}`);
        if (unblockResult.errno !== 0) throw new Error(unblockResult.stderr || 'Failed to unblock UID');
        const currentData = await readExclusionsJson();
        const newData = currentData.filter(app => String(app.uid) !== String(uid));
        await writeExclusionsJson(newData);
        domItem.remove();
        const listContainer = document.getElementById('exclusions-list');
        if (listContainer.children.length === 0)
            renderEmptyState(listContainer, '(._.)', translate('no_exclusions_yet'));
    } catch {
        showToast(translate('error_unblocking'));
        domItem.style.opacity = '1';
        domItem.style.pointerEvents = 'auto';
    }
}

async function addExclusion(uid, label, pkg) {
    const uidStr = String(uid).trim();
    if (!uidStr) return showToast(translate('error_blocking'));

    try {
        const currentData = await readExclusionsJson();
        const alreadySaved = currentData.some(app => String(app.uid) === uidStr);
        const blockResult = await exec(`${NM_BIN} uid add ${uidStr}`);
        if (!alreadySaved) {
            currentData.push({ uid: uidStr, label: label, pkg: pkg });
            const persistResult = await writeExclusionsJson(currentData);
            if (persistResult.errno !== 0) throw new Error(persistResult.stderr || 'Failed to save exclusion metadata');
        }

        if (alreadySaved) showToast(translate('blocked_already'));
        else if (blockResult.errno !== 0) showToast(translate('blocked_saved'));
        else showToast(translate('blocked', { name: label }));
    } catch { showToast(translate('error_blocking')); }

    await loadExclusions();
}

// Options
const setDumpNowVisible = on => {
    const btn = document.getElementById('btn-dump-now');
    if (!btn) return;
    btn.classList.toggle('is-visible', !!on);
    btn.setAttribute('aria-hidden', on ? 'false' : 'true');
};

let optionsInitialized = false;
async function loadOptions() {
    if (!optionsInitialized) initOptionsUI();

    const swSafe = document.querySelector('#setting-safemode input');
    const swDumpRules = document.querySelector('#setting-dumprule input');
    const swIso = document.querySelector('#setting-isolated input');
    const swIsoCard = document.getElementById('setting-isolated-card');

    const state = await readUiState();

    if (swSafe)
        swSafe.checked = state.safeMode;

    if (swDumpRules) {
        swDumpRules.checked = state.dumpRules;
        setDumpNowVisible(state.dumpRules);
    }

    if (swIso && swIsoCard) {
        const safeModeCard = document.getElementById('setting-safemode').closest('.segment-card');
        const out = state.isolated;

        if (out === '1' || out === '0') {
            swIsoCard.style.display = '';
            if (safeModeCard) {
                safeModeCard.style.borderStartStartRadius = '';
                safeModeCard.style.borderStartEndRadius = '';
            }
            swIso.checked = (out === '1');
        } else {
            if (safeModeCard) {
                safeModeCard.style.borderStartStartRadius = 'var(--nm-segment-outer-corner)';
                safeModeCard.style.borderStartEndRadius = 'var(--nm-segment-outer-corner)';
            }
        }
    }
}

function initOptionsUI() {
    optionsInitialized = true;
    renderThemePicker();

    const swMat = document.querySelector('#setting-material input');
    const swExpressive = document.querySelector('#setting-expressive input');
    const customColCard = document.getElementById('custom-color-card');
    const colorIndicator = document.getElementById('custom-color-indicator');
    const dialogPresets = document.getElementById('dialog-color-presets');
    const dialogAdv = document.getElementById('dialog-adv-color');

    if (swMat && customColCard && colorIndicator) {
        const matCard = swMat.closest('.segment-card');
        const expressiveCard = swExpressive ? swExpressive.closest('.segment-card') : null;
        const updateAppearanceCards = () => {
            customColCard.style.display = isMaterial ? 'none' : '';
            // when custom color is hidden, expressive is the visual last card in this group
            if (expressiveCard) {
                expressiveCard.style.borderEndStartRadius = isMaterial ? 'var(--nm-segment-outer-corner)' : '';
                expressiveCard.style.borderEndEndRadius = isMaterial ? 'var(--nm-segment-outer-corner)' : '';
            }
            if (matCard) {
                matCard.style.borderEndStartRadius = '';
                matCard.style.borderEndEndRadius = '';
            }
        };

        swMat.checked = isMaterial;
        if (swExpressive) swExpressive.checked = useExpressivePalette;
        colorIndicator.style.backgroundColor = customColor;
        updateAppearanceCards();

        swMat.onchange = (e) => {
            isMaterial = e.target.checked;
            if (isMaterial) { _nmSeed = null; _nmSeedSource = null; }
            localStorage.setItem('nm_material', isMaterial);
            updateAppearanceCards();
            applyAppearance();
            syncThemeToDisk();
        };

        if (swExpressive) {
            swExpressive.onchange = (e) => {
                useExpressivePalette = e.target.checked;
                localStorage.setItem('nm_expressive', useExpressivePalette);
                applyAppearance();
                syncThemeToDisk();
            };
        }

        let originalColor = customColor;
        let isAdvOpen = false;

        const renderPresets = () => {
            const grid = document.getElementById('color-presets-grid');
            grid.replaceChildren();
            const PALETTE = ['#ba1a1a', '#e86d28', '#d6b007', '#4c6b1f', '#006874', '#0061a4', '#3f5aa6', '#9a25ae'];
            PALETTE.forEach(c => {
                const btn = document.createElement('div');
                btn.className = `preset-swatch ${c === customColor ? 'selected' : ''}`;
                btn.style.backgroundColor = c;
                btn.onclick = () => {
                    customColor = c;
                    originalColor = c;
                    localStorage.setItem('nm_custom_color', customColor);
                    applyAppearance();
                    renderPresets();
                    colorIndicator.style.backgroundColor = customColor;
                    syncThemeToDisk();
                };
                grid.appendChild(btn);
            });
        };

        const initAdvancedPicker = () => {
            const { h, s, l } = hexToHSL(customColor);
            const hInp = document.getElementById('adv-slider-h'),
                  sInp = document.getElementById('adv-slider-s'),
                  lInp = document.getElementById('adv-slider-l');
            const preview = document.getElementById('adv-color-preview');
            const hexInp = document.getElementById('adv-hex-input');

            hInp.value = h;
            sInp.value = s;
            lInp.value = l;

            let isTypingHex = false;
            const updateLive = () => {
                const hex = hslToHex(hInp.value, sInp.value, lInp.value);
                preview.style.backgroundColor = hex;
                customColor = hex; 
                applyAppearance();
                if (!isTypingHex && hexInp)
                    hexInp.value = hex.substring(1).toUpperCase();
            };

            hInp.oninput = updateLive;
            sInp.oninput = updateLive;
            lInp.oninput = updateLive;
            
            // Hex Input Logic
            if (hexInp) {
                hexInp.oninput = (e) => {
                    isTypingHex = true;
                    let val = e.target.value.replace(/[^0-9A-Fa-f]/g, '');
                    let parsedHex = null;
                    if (val.length === 6)
                        parsedHex = '#' + val;
                    else if (val.length === 3)
                        parsedHex = '#' + val[0] + val[0] + val[1] + val[1] + val[2] + val[2];

                    if (parsedHex) {
                        const newHsl = hexToHSL(parsedHex);
                        hInp.value = newHsl.h;
                        sInp.value = newHsl.s;
                        lInp.value = newHsl.l;
                        preview.style.backgroundColor = parsedHex;
                        customColor = parsedHex;
                        applyAppearance();
                    }
                    isTypingHex = false;
                };

                hexInp.onblur = () => {
                    let val = hexInp.value.replace(/[^0-9A-Fa-f]/g, '');
                    if (val.length === 3)
                        val = val[0] + val[0] + val[1] + val[1] + val[2] + val[2];
                    if (val.length !== 6) {
                        val = customColor.substring(1);
                    }
                    hexInp.value = val.toUpperCase();
                };
            }

            updateLive();
        };
        nmDialogClosers.presets = () => { dialogPresets.classList.remove('show'); };
        nmDialogClosers.advanced = () => {
            if (!isAdvOpen) return;
            dialogAdv.classList.remove('show');
            isAdvOpen = false;
            customColor = originalColor;
            applyAppearance();
            renderPresets();
        };

        customColCard.onclick = () => {
            originalColor = customColor;
            nmPush({ level: 1, dialog: 'colorPresets' });
            dialogPresets.classList.add('show');
            renderPresets();
        };

        document.getElementById('btn-color-presets-close').onclick = () => history.back();
        document.getElementById('btn-adv-color-open').onclick = () => {
            isAdvOpen = true;
            nmPush({ level: 1, dialog: 'advancedColor' });
            dialogAdv.classList.add('show');
            initAdvancedPicker();
        };
        document.getElementById('btn-adv-color-cancel').onclick = () => history.back();
        document.getElementById('btn-adv-color-accept').onclick = () => {
            originalColor = customColor;
            localStorage.setItem('nm_custom_color', customColor);
            colorIndicator.style.backgroundColor = customColor;
            history.back();
            syncThemeToDisk();
        };
    }

    const swSafe = document.querySelector('#setting-safemode input');
    const swDumpRules = document.querySelector('#setting-dumprule input');
    const swIso = document.querySelector('#setting-isolated input');
    const swIsoCard = document.getElementById('setting-isolated-card');
    const btnDumpNow = document.getElementById('btn-dump-now');
    const btnClearRules = document.getElementById('btn-clear-rules-only');
    const btnClearUids = document.getElementById('btn-clear-uids-only');
    const btnClearAll = document.getElementById('btn-clear-all');

    if (swSafe)
        swSafe.onchange = e => exec(e.target.checked
            ? `touch ${FILES.disable}; echo manual > ${NM_DATA}/.disable_reason`
            : `rm -f ${FILES.disable} ${NM_DATA}/.disable_reason`);

    if (swDumpRules)
        swDumpRules.onchange = async e => {
            const on = e.target.checked;
            await exec(on ? `touch ${FILES.dump_rules}` : `rm ${FILES.dump_rules}`);
            setDumpNowVisible(on);
        };

    if (btnDumpNow) {
        btnDumpNow.onclick = async () => {
            btnDumpNow.disabled = true;
            try {
                const r = await exec(`sh -c 'MODDIR=${MOD_DIR}/nomount; . "$MODDIR/common.sh"; dump_all_rules_logcat by webui'`);
                if (r.errno !== 0) throw new Error(r.stderr || 'dump failed');
                showToast(translate('dump_done'));
            } catch { showToast(translate('dump_failed')); }
            btnDumpNow.disabled = false;
        };
    }

    if (swIso && swIsoCard) {
        swIso.onchange = async (e) => {
            const isChecked = e.target.checked;
            swIsoCard.dataset.busy = 'true';
            await exec(`${NM_BIN} uid block_isolated ${isChecked ? 'on' : 'off'}`);
            await exec(isChecked ? `touch ${FILES.isolated}` : `rm ${FILES.isolated}`);
            delete swIsoCard.dataset.busy;
        };
    }

    if (btnClearRules) {
        btnClearRules.onclick = async () => {
            showToast(translate('clear_rules_toast'));
            try {
                const clearResult = await exec(`${NM_BIN} rule clear`);
                if (clearResult.errno !== 0) throw new Error(clearResult.stderr || 'Failed to clear runtime rules');
                showToast(translate('clear_rules_done'));
                loadModules();
            } catch { showToast(translate('save_failed') || "Failed"); }
        };
    }

    if (btnClearUids) {
        btnClearUids.onclick = async () => {
            showToast(translate('clear_uids_toast'));
            try {
                const persistResult = await writeExclusionsJson([]); 
                if (persistResult.errno !== 0) throw new Error(persistResult.stderr || 'Failed to clear exclusions cache');
                const clearResult = await exec(`${NM_BIN} uid clear`);
                if (clearResult.errno !== 0) throw new Error(clearResult.stderr || 'Failed to clear runtime UIDs');
                showToast(translate('clear_uids_done'));
                loadExclusions();
            } catch { showToast(translate('save_failed') || "Failed"); }
        };
    }

    if (btnClearAll) {
        btnClearAll.onclick = async () => {
            showToast(translate('clear_all_toast'));
            try {
                const persistResult = await writeExclusionsJson([]); 
                if (persistResult.errno !== 0) throw new Error(persistResult.stderr || 'Failed to clear exclusions cache');
                const clearResult = await exec(`${NM_BIN} clear all`);
                if (clearResult.errno !== 0) throw new Error(clearResult.stderr || 'Failed to clear runtime rules');
                showToast(translate('clear_all_done'));
                loadModules();
                loadExclusions();
            } catch { showToast(translate('save_failed')); }
        };
    }
}

let isGlobalLoading = false;

// Pull-to-Refresh (MD3Expressive shape indicator)
const PTR_SHAPES = (() => {
    const RAW = {
        'soft-burst':'M175.147 33.1508C181.983 22.2831 198.017 22.2831 204.853 33.1508L221.238 59.2009C225.731 66.3458 234.797 69.2506 242.692 66.0751L271.475 54.4972C283.482 49.6671 296.455 58.9613 295.507 71.7154L293.235 102.288C292.612 110.673 298.215 118.278 306.494 120.284L336.681 127.601C349.275 130.653 354.23 145.692 345.861 155.461L325.8 178.877C320.298 185.3 320.298 194.7 325.8 201.123L345.861 224.539C354.23 234.308 349.275 249.347 336.681 252.399L306.494 259.716C298.215 261.722 292.612 269.327 293.235 277.712L295.507 308.285C296.455 321.039 283.482 330.333 271.475 325.503L242.692 313.925C234.797 310.749 225.731 313.654 221.238 320.799L204.853 346.849C198.017 357.717 181.983 357.717 175.147 346.849L158.762 320.799C154.269 313.654 145.203 310.749 137.308 313.925L108.525 325.503C96.5177 330.333 83.5454 321.039 84.4931 308.285L86.7649 277.712C87.388 269.327 81.785 261.722 73.5056 259.716L43.3186 252.399C30.7252 249.347 25.7702 234.308 34.1391 224.539L54.1997 201.123C59.7018 194.7 59.7018 185.3 54.1997 178.877L34.1391 155.461C25.7702 145.692 30.7252 130.653 43.3186 127.601L73.5056 120.284C81.785 118.278 87.388 110.673 86.7649 102.288L84.4931 71.7154C83.5454 58.9613 96.5177 49.6671 108.525 54.4972L137.308 66.0751C145.203 69.2506 154.269 66.3458 158.762 59.201L175.147 33.1508Z',
        '7-sided-cookie':'M142.67 51.7842C146.243 48.6394 148.029 47.067 149.671 45.7954C173.425 27.4015 206.575 27.4015 230.329 45.7954C231.971 47.067 233.757 48.6394 237.33 51.7842C238.526 52.8372 239.124 53.3636 239.724 53.8672C248.136 60.9247 258.171 65.7683 268.92 67.9594C269.688 68.1158 270.471 68.2562 272.038 68.537C276.719 69.3756 279.059 69.7949 281.075 70.2889C310.234 77.4346 330.902 103.411 331.364 133.493C331.396 135.573 331.283 137.953 331.057 142.713C330.982 144.307 330.944 145.104 330.925 145.888C330.665 156.88 333.143 167.763 338.136 177.553C338.493 178.252 338.872 178.953 339.63 180.356C341.894 184.547 343.026 186.642 343.897 188.53C356.503 215.834 349.127 248.226 325.949 267.344C324.347 268.666 322.42 270.061 318.566 272.852C317.276 273.787 316.63 274.254 316.007 274.729C307.27 281.377 300.326 290.105 295.803 300.122C295.48 300.837 295.169 301.571 294.547 303.04C292.69 307.427 291.761 309.62 290.832 311.48C277.393 338.382 247.526 352.798 218.162 346.556C216.132 346.124 213.842 345.484 209.262 344.204C207.728 343.776 206.962 343.562 206.203 343.369C195.569 340.668 184.431 340.668 173.797 343.369C173.038 343.562 172.272 343.776 170.738 344.204C166.158 345.484 163.868 346.124 161.838 346.556C132.474 352.798 102.607 338.382 89.168 311.48C88.2388 309.62 87.3102 307.427 85.453 303.04C84.8311 301.571 84.5202 300.837 84.1975 300.122C79.6741 290.105 72.7297 281.377 63.993 274.729C63.3696 274.254 62.7244 273.787 61.434 272.852C57.5801 270.061 55.6532 268.666 54.0507 267.344C30.873 248.226 23.4965 215.834 36.1027 188.53C36.9742 186.642 38.1062 184.547 40.3703 180.356C41.1283 178.953 41.5074 178.252 41.8636 177.553C46.8568 167.763 49.3353 156.88 49.0745 145.888C49.0559 145.104 49.0182 144.307 48.9426 142.713C48.7168 137.953 48.6039 135.573 48.6359 133.493C49.0982 103.411 69.7665 77.4346 98.9252 70.2889C100.941 69.7949 103.281 69.3756 107.962 68.537C109.529 68.2562 110.312 68.1158 111.08 67.9594C121.829 65.7683 131.864 60.9247 140.276 53.8672C140.876 53.3636 141.474 52.8372 142.67 51.7842Z',
        'pentagon':'M155.064 49.459C176.093 34.1803 204.569 34.1803 225.598 49.459L322.926 120.171C343.955 135.45 352.754 162.532 344.722 187.253L307.546 301.668C299.514 326.39 276.476 343.127 250.483 343.127H130.18C104.186 343.127 81.1489 326.39 73.1164 301.668L35.9407 187.253C27.9082 162.532 36.7077 135.45 57.737 120.171L155.064 49.459Z',
        'pill':'M116.116 71.7851C169.162 18.7383 255.168 18.7383 308.215 71.7851C361.262 124.832 361.262 210.838 308.215 263.884L263.884 308.215C210.838 361.262 124.832 361.262 71.7851 308.215C18.7383 255.168 18.7383 169.162 71.7851 116.116L116.116 71.7851Z',
        'very-sunny':'M166.725 43.1869C177.261 25.6044 202.739 25.6044 213.275 43.1868L225.124 62.9597C231.268 73.2136 243.399 78.2385 254.995 75.3327L277.355 69.7294C297.237 64.7468 315.253 82.7627 310.271 102.645L304.667 125.005C301.762 136.601 306.786 148.732 317.04 154.876L336.813 166.725C354.396 177.261 354.396 202.739 336.813 213.275L317.04 225.124C306.786 231.268 301.762 243.399 304.667 254.995L310.271 277.355C315.253 297.237 297.237 315.253 277.355 310.271L254.995 304.667C243.399 301.762 231.268 306.786 225.124 317.04L213.275 336.813C202.739 354.396 177.261 354.396 166.725 336.813L154.876 317.04C148.732 306.786 136.601 301.762 125.005 304.667L102.646 310.271C82.7627 315.253 64.7468 297.237 69.7294 277.355L75.3327 254.995C78.2385 243.399 73.2136 231.268 62.9597 225.124L43.1869 213.275C25.6044 202.739 25.6044 177.261 43.1868 166.725L62.9597 154.876C73.2136 148.732 78.2385 136.601 75.3327 125.005L69.7294 102.646C64.7468 82.7627 82.7627 64.7468 102.645 69.7294L125.005 75.3327C136.601 78.2385 148.732 73.2136 154.876 62.9597L166.725 43.1869Z',
        '4-sided-cookie':'M230.389 50.473C293.109 23.2328 356.767 86.8908 329.527 149.611L325.023 159.981C316.707 179.13 316.707 200.87 325.023 220.019L329.527 230.389C356.767 293.109 293.109 356.767 230.389 329.527L220.019 325.023C200.87 316.707 179.13 316.707 159.981 325.023L149.611 329.527C86.8908 356.767 23.2328 293.109 50.473 230.389L54.9768 220.019C63.2934 200.87 63.2934 179.13 54.9768 159.981L50.473 149.611C23.2328 86.8908 86.8908 23.2328 149.611 50.473L159.981 54.9768C179.13 63.2934 200.87 63.2934 220.019 54.9768L230.389 50.473Z',
        'oval':'M271.309 271.309C201.705 340.913 108.877 360.935 63.9707 316.029C19.0648 271.123 39.0867 178.295 108.691 108.691C178.295 39.0867 271.123 19.0648 316.029 63.9707C360.935 108.877 340.913 201.705 271.309 271.309Z',
    };
    const ORDER = ['soft-burst','7-sided-cookie','pentagon','pill','very-sunny','4-sided-cookie','oval'];
    const N = 72;
    const SIZE = 14;

    const parsePath = (d) => {
        const cmds = d.match(/[a-zA-Z][^a-zA-Z]*/g) || [];
        return cmds.map(cmd => ({
            type: cmd[0],
            nums: (cmd.slice(1).trim().match(/-?\d*\.?\d+(?:e[+-]?\d+)?/gi) || []).map(Number),
        }));
    };
    const cubic = (p0,p1,p2,p3,t) => { const u=1-t; return [u*u*u*p0[0]+3*u*u*t*p1[0]+3*u*t*t*p2[0]+t*t*t*p3[0], u*u*u*p0[1]+3*u*u*t*p1[1]+3*u*t*t*p2[1]+t*t*t*p3[1]]; };
    const samplePath = (d) => {
        const cmds = parsePath(d);
        let cur=[0,0], start=[0,0]; const segs=[];
        for (const s of cmds) {
            const n=s.nums;
            if (s.type==='M') { cur=[n[0],n[1]]; start=cur; }
            else if (s.type==='L') { const nx=[n[0],n[1]]; segs.push({type:'L',pts:[cur,nx],len:Math.hypot(nx[0]-cur[0],nx[1]-cur[1])}); cur=nx; }
            else if (s.type==='C') {
                const p1=[n[0],n[1]], p2=[n[2],n[3]], p3=[n[4],n[5]];
                let len=0, prev=cur;
                for (let i=1;i<=20;i++){ const pt=cubic(cur,p1,p2,p3,i/20); len+=Math.hypot(pt[0]-prev[0],pt[1]-prev[1]); prev=pt; }
                segs.push({type:'C',pts:[cur,p1,p2,p3],len}); cur=p3;
            } else if (s.type==='Z') { segs.push({type:'L',pts:[cur,start],len:Math.hypot(start[0]-cur[0],start[1]-cur[1])}); cur=start; }
        }
        const total = segs.reduce((a,x)=>a+x.len,0) || 1;
        const step = total/(N-1); const out=[]; let dist=0, si=0;
        for (let i=0;i<N;i++){
            const target=i*step;
            while (si<segs.length-1 && dist+segs[si].len < target) { dist+=segs[si].len; si++; }
            const seg=segs[si]; const lt = seg.len>0 ? (target-dist)/seg.len : 0;
            if (seg.type==='L') { const [p0,p1]=seg.pts; out.push([p0[0]+(p1[0]-p0[0])*lt, p0[1]+(p1[1]-p0[1])*lt]); }
            else { const [p0,p1,p2,p3]=seg.pts; out.push(cubic(p0,p1,p2,p3,Math.max(0,Math.min(1,lt)))); }
        }
        return out;
    };
    const signedArea = (pts) => { let a=0; for (let i=0;i<pts.length;i++){ const p=pts[i],q=pts[(i+1)%pts.length]; a+=p[0]*q[1]-q[0]*p[1]; } return a/2; };
    const rotate = (arr,off) => { const out=new Array(arr.length); for(let i=0;i<arr.length;i++) out[i]=arr[(i+off)%arr.length]; return out; };
    const bestShift = (target, source) => {
        const n=Math.min(target.length,source.length); let bestK=0,best=Infinity;
        for (let k=0;k<n;k++){ let score=0; for(let i=0;i<n;i++){ const s=source[(i+k)%n],t=target[i]; const dx=s[0]-t[0],dy=s[1]-t[1]; score+=dx*dx+dy*dy; if(score>=best) break; } if(score<best){best=score; bestK=k;} }
        return bestK;
    };
    const sampled = ORDER.map(name => samplePath(RAW[name]));
    const norm = sampled.map(pts => pts.map(([x,y]) => [x/380, y/380]));
    const refSign = Math.sign(signedArea(norm[0]));
    for (let i=1;i<norm.length;i++){
        let set = norm[i];
        const sign = Math.sign(signedArea(set));
        if (sign !== 0 && sign !== refSign) set = set.slice().reverse();
        norm[i] = rotate(set, bestShift(norm[0], set));
    }
    return norm.map(pts => pts.map(([x,y]) => [12 + (x - 0.5) * SIZE, 12 + (y - 0.5) * SIZE]));
})();

const PTR_SCRUB_MS = 650;
const PTR_ROTATE_SPEED = 0.30;

function ptrSmoothPath(pts) {
    let d = `M${pts[0][0].toFixed(2)} ${pts[0][1].toFixed(2)}`;
    for (let i = 1; i < pts.length; i++) d += `L${pts[i][0].toFixed(2)} ${pts[i][1].toFixed(2)}`;
    return d + ' Z';
}

function ptrLerpShape(a, b, t) {
    return a.map((p, i) => [p[0] + (b[i][0] - p[0]) * t, p[1] + (b[i][1] - p[1]) * t]);
}

function ptrRenderShape(tGlobal) {
    const cycle = 650;
    const total = PTR_SHAPES.length;
    const idx = Math.floor(tGlobal / cycle) % total;
    const next = (idx + 1) % total;
    const t = (tGlobal % cycle) / cycle;
    const ease = t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2;
    return ptrSmoothPath(ptrLerpShape(PTR_SHAPES[idx], PTR_SHAPES[next], ease));
}

function ptrApplyFrame(indicator, elapsed) {
    const path = indicator?.querySelector('.ptr-shape-path');
    const svg = indicator?.querySelector('.ptr-shape');
    if (path) path.setAttribute('d', ptrRenderShape(elapsed));
    if (svg) svg.style.transform = `rotate(${elapsed * PTR_ROTATE_SPEED}deg)`;
}

let ptrAnimId = 0;
function ptrStartAnim(indicator, initialElapsed = 0) {
    if (ptrAnimId) return;
    const start = performance.now() - initialElapsed;
    const tick = (now) => {
        const refreshing = document.querySelectorAll('.pull-to-refresh-indicator.refreshing');
        if (!refreshing.length) { ptrAnimId = 0; return; }
        const elapsed = now - start;
        const d = ptrRenderShape(elapsed);
        const rot = elapsed * PTR_ROTATE_SPEED;
        refreshing.forEach(ind => {
            const path = ind.querySelector('.ptr-shape-path');
            const svg = ind.querySelector('.ptr-shape');
            if (path) path.setAttribute('d', d);
            if (svg) svg.style.transform = `rotate(${rot}deg)`;
        });
        ptrAnimId = requestAnimationFrame(tick);
    };
    ptrAnimId = requestAnimationFrame(tick);
}

function ptrStopAnim() {
    if (!document.querySelector('.pull-to-refresh-indicator.refreshing')) {
        if (ptrAnimId) { cancelAnimationFrame(ptrAnimId); ptrAnimId = 0; }
    }
}

function ptrInitShapes() {
    const d = ptrSmoothPath(PTR_SHAPES[0]);
    document.querySelectorAll('.ptr-shape-path').forEach(p => p.setAttribute('d', d));
}

function attachPullToRefresh(containerSelector, indicatorSelector, threshold, refreshCallback, canRefresh = () => true) {
    const container = document.querySelector(containerSelector);
    const indicator = document.querySelector(indicatorSelector);
    const indicatorShape = indicator?.querySelector('.ptr-shape');
    if (!container || !indicator) return;

    let startY = 0, pullDist = 0;
    const hiddenY = -56;

    container.addEventListener('touchstart', (e) => {
        if (!isGlobalLoading && container.scrollTop <= 0 && canRefresh()) {
            startY = e.touches[0].pageY; 
            indicator.style.transition = 'none';
            if (indicatorShape) {
                indicatorShape.style.transition = 'none';
                indicatorShape.style.transform = 'rotate(0deg)';
            }
            ptrApplyFrame(indicator, 0);
        } else {
            startY = 0;
        }
    }, { passive: true });

    container.addEventListener('touchmove', (e) => {
        if (startY === 0 || isGlobalLoading) return;
        pullDist = (e.touches[0].pageY - startY) * 0.4;
        
        if (pullDist > 0 && container.scrollTop <= 0) {
            if (e.cancelable) e.preventDefault();
            const progress = Math.min(1, pullDist / threshold);
            indicator.style.transform = `translate3d(0, ${Math.min(pullDist, threshold) + hiddenY}px, 0)`;
            indicator.style.opacity = Math.min(1, pullDist / threshold);
            ptrApplyFrame(indicator, progress * PTR_SCRUB_MS);
        }
    }, { passive: false });

    container.addEventListener('touchend', async () => {
        if (startY === 0 || isGlobalLoading) return;
        indicator.style.transition = 'transform 0.25s cubic-bezier(0.2, 0, 0, 1), opacity 0.2s ease';

        if (pullDist >= threshold) {
            isGlobalLoading = true; 
            indicator.classList.add('refreshing');
            indicator.style.transform = `translate3d(0, ${threshold + hiddenY}px, 0)`; 
            indicator.style.opacity = '1';
            ptrStartAnim(indicator, PTR_SCRUB_MS);

            try { 
                const started = Date.now();
                await refreshCallback(); 
                const elapsed = Date.now() - started;
                const minVisible = 1500;
                if (elapsed < minVisible) await new Promise(resolve => setTimeout(resolve, minVisible - elapsed));
            } catch { 
                showToast(translate('refresh_failed')); 
            } finally { 
                resetIndicator(); 
            }
        } else {
            resetIndicator();
        }
        startY = pullDist = 0;
    });

    function resetIndicator() {
        isGlobalLoading = false; 
        indicator.classList.remove('refreshing');
        indicator.style.transform = `translate3d(0, ${hiddenY}px, 0)`; 
        indicator.style.opacity = '0';
        ptrStopAnim();
        setTimeout(() => {
            if (indicatorShape) {
                indicatorShape.style.transition = '';
                indicatorShape.style.transform = 'rotate(0deg)';
            }
        }, 300);
    }
}

async function refreshCurrentView() {
    const id = document.querySelector('.view-content.active')?.id;
    if (id === 'view-home') await loadHome();
    else if (id === 'view-modules' && driverAvailable) await loadModules();
    else if (id === 'view-exclusions' && driverAvailable) await loadExclusions();
    else if (id === 'view-options') await loadOptions();
}

let nmUidModalResolver = null;
let nmUidModalPendingValue = null;

function closeUidModalFromHistory() {
    const modal = document.getElementById('uid-input-modal');
    if (!modal?.classList.contains('active')) return;
    modal.classList.remove('active');
    document.getElementById('manual-uid-input')?.blur();
    const resolve = nmUidModalResolver;
    const value = nmUidModalPendingValue;
    nmUidModalResolver = null;
    nmUidModalPendingValue = null;
    resolve?.(value);
}

function getManualUid() {
    return new Promise(resolve => {
        nmUidModalResolver = resolve;
        nmUidModalPendingValue = null;
        const modalDialog = document.getElementById('uid-input-modal');
        const input = document.getElementById('manual-uid-input');
        const btnCancel = document.getElementById('btn-cancel-uid');
        const btnAdd = document.getElementById('btn-confirm-uid');
        modalDialog.classList.add('active');
        input.value = '';
        setTimeout(() => input.focus(), 150);
        nmPush({ level: 3 });
        btnCancel.onclick = () => history.back();
        btnAdd.onclick = () => { nmUidModalPendingValue = input.value; history.back(); };
        modalDialog.onclick = (e) => { if (e.target === modalDialog) history.back(); };
    });
}

function initDelegationAndAttach() {
    const handleIconError = (e) => {
        const img = e.target;
        if (!(img instanceof HTMLImageElement) || img.dataset.iconFallback) return;
        img.dataset.iconFallback = '1';
        img.src = APP_ICON_FALLBACK;
    };
    document.getElementById('app-list-container')?.addEventListener('error', handleIconError, true);
    document.getElementById('exclusions-list')?.addEventListener('error', handleIconError, true);

    const updateModuleCardDOM = async (card, modId) => {
        const mod = (await readModules([modId])).find(m => m.modId === modId);
        const newFileCount = mod?.fileCount ?? 0;
        const statusKey = mod?.statusKey ?? 'status_inactive';
        const nowLoaded = newFileCount > 0;

        const cached = moduleInfoCache.find(m => m.modId === modId);
        if (cached) { cached.fileCount = newFileCount; cached.statusKey = statusKey; }

        const filesChip = card.querySelector('.files-chip');
        if (newFileCount > 0) {
            filesChip.style.display = '';
            card.querySelector('.files-count-text').textContent = translate('modules_injected_files', { count: newFileCount });
        } else {
            filesChip.style.display = 'none';
        }

        const statusChip = card.querySelector('.status-chip');
        statusChip.textContent = translate(statusKey);
        statusChip.className = `status-chip md-chip status-${statusKey.replace('status_', '')}`;

        const hotBtn = card.querySelector('.btn-hot-action');
        const btnSpan = hotBtn.querySelector('span');

        updateHomeStats();

        if (nowLoaded) {
            hotBtn.classList.add('unload');
            btnSpan.textContent = translate('modules_hot_unload');
        } else {
            hotBtn.classList.remove('unload');
            btnSpan.textContent = translate('modules_hot_load');
        }
    };

    document.getElementById('modules-list')?.addEventListener('change', async (e) => {
        const toggle = e.target.closest('.switch-input');
        if (!toggle) return;
        const labelContainer = toggle.closest('.custom-switch');
        if (labelContainer.dataset.busy) {
            e.preventDefault();
            return;
        }
        const card = toggle.closest('.module-card');
        const modId = card.dataset.moduleId;
        labelContainer.dataset.busy = 'true';
        labelContainer.classList.add('switch-busy');
        const isChecked = toggle.checked;

        try {
            if (isChecked) { await exec(`rm -f ${shellQuote(`${MOD_DIR}/${modId}/disable`)}`); await loadModule(modId); }
            else { await unloadModule(modId); await exec(`touch ${shellQuote(`${MOD_DIR}/${modId}/disable`)}`); }
            await updateModuleCardDOM(card, modId);
        } catch (err) {
            showToast(`Error: ${err.message}`);
            toggle.checked = !isChecked;
        } finally {
            labelContainer.classList.remove('switch-busy');
            delete labelContainer.dataset.busy;
        }
    });

    document.getElementById('modules-list')?.addEventListener('click', async (e) => {
        const hotBtn = e.target.closest('.btn-hot-action');
        if (hotBtn && !hotBtn.disabled) {
            hotBtn.disabled = true;
            const card = hotBtn.closest('.module-card');
            const modId = card.dataset.moduleId;
            const isExternal = card.dataset.external === '1';
            const isLoaded = hotBtn.classList.contains('unload');
            const btnSpan = hotBtn.querySelector('span');
            const originalText = btnSpan.textContent;
            btnSpan.textContent = translate('loading') || '...';

            try {
                if (isExternal) {
                    isLoaded ? await unloadExternalModule(modId) : await loadExternalModule(modId);
                } else {
                    isLoaded ? await unloadModule(modId) : await loadModule(modId);
                }
                await updateModuleCardDOM(card, modId);
            }
            catch (err) {
                showToast(`Error: ${err.message}`);
                btnSpan.textContent = originalText;
            }
            finally {
                hotBtn.disabled = false;
            }
        }
    });

    document.getElementById('modules-list')?.addEventListener('click', async (e) => {
    const skipBtn = e.target.closest('.btn-skip-action');
    if (skipBtn && !skipBtn.disabled) {
        skipBtn.disabled = true;
        const card = skipBtn.closest('.module-card');
        const modId = card.dataset.moduleId;
        const wasSkipped = skipBtn.classList.contains('unskip');
        const skipFile = `${MOD_DIR}/${modId}/skip_mount`;

        try {
            await exec(wasSkipped ? `rm -f ${shellQuote(skipFile)}` : `touch ${shellQuote(skipFile)}`);
            skipBtn.classList.toggle('unskip', !wasSkipped);
            skipBtn.querySelector('span').textContent = translate(!wasSkipped ? 'modules_unskip' : 'modules_skip');
            await updateModuleCardDOM(card, modId);
        } catch (err) {
            showToast(`Error: ${err.message}`);
        } finally {
            skipBtn.disabled = false;
        }
    }
});

    document.getElementById('exclusions-list')?.addEventListener('click', (e) => {
        const delBtn = e.target.closest('.btn-delete');
        if (delBtn) {
            const item = delBtn.closest('.setting-item');
            const uid = item.dataset.uid;
            const label = item.dataset.label;
            item.style.opacity = '0.5';
            item.style.pointerEvents = 'none';
            removeExclusion(uid, label, item);
        }
    });

    let pressTimer, touchMoved = false;
    const exitMultiSelectMode = window.exitMultiSelectMode = () => {
        isMultiSelectMode = false;
        selectedAppsMap.clear();
        document.querySelectorAll('.app-item.selected').forEach(el => el.classList.remove('selected'));
        const fab = document.getElementById('modal-fab-action');
        if (fab) {
            fab.classList.remove('mode-check');
            const icon = fab.querySelector('md-icon');
            if (icon) {
                icon.innerHTML = ''; 
                icon.dataset.iconVariant = 'force_redraw'; 
                setIcon(icon, 'edit', 'outline');
            }
        }
    };

    const toggleAppSelection = (item) => {
        const uid = item.dataset.uid;
        if (selectedAppsMap.has(uid)) {
            selectedAppsMap.delete(uid);
            item.classList.remove('selected');
            if (selectedAppsMap.size === 0) exitMultiSelectMode();
        } else {
            selectedAppsMap.set(uid, { uid, label: item.dataset.label, pkg: item.dataset.pkg });
            item.classList.add('selected');
        }
    };

    const container = document.getElementById('app-list-container');
    container?.addEventListener('touchstart', (e) => {
        touchMoved = false;
        const item = e.target.closest('.app-item');
        if (!item || item.dataset.busy) return;
        pressTimer = setTimeout(() => {
            if (!isMultiSelectMode) {
                if (navigator.vibrate) navigator.vibrate(50);
                isMultiSelectMode = true;
                const fab = document.getElementById('modal-fab-action');
                if (fab) {
                    fab.classList.add('mode-check');
                    const icon = fab.querySelector('md-icon');
                    if (icon) {
                        icon.innerHTML = ''; 
                        icon.dataset.iconVariant = 'force_redraw';
                        setIcon(icon, 'check', 'outline');
                    }
                }
                toggleAppSelection(item);
            }
        }, 500);
    }, { passive: true });

    container?.addEventListener('touchmove', () => { touchMoved = true; clearTimeout(pressTimer); }, { passive: true });
    container?.addEventListener('touchend', () => clearTimeout(pressTimer));
    container?.addEventListener('click', (e) => {
        const item = e.target.closest('.app-item');
        if (!item || item.dataset.busy || touchMoved) return;

        if (isMultiSelectMode) {
            toggleAppSelection(item);
        } else {
            item.dataset.busy = 'true';
            const { uid, label, pkg } = item.dataset;
            closeAppSelector();
            setTimeout(async () => { await addExclusion(uid, label, pkg); }, 50);
        }
    });

    document.getElementById('modal-fab-action')?.addEventListener('click', async () => {
        if (isMultiSelectMode) {
            const appsToSave = new Map(selectedAppsMap);
            exitMultiSelectMode();
            closeAppSelector();
            if (appsToSave.size > 0) {
                try {
                    const currentData = await readExclusionsJson();
                    const existingUids = new Set(currentData.map(a => String(a.uid)));
                    let uidsBash = [];
                    appsToSave.forEach((app, uid) => {
                        if (!existingUids.has(uid)) currentData.push(app);
                        uidsBash.push(uid);
                    });

                    await writeExclusionsJson(currentData);
                    await exec(`${NM_BIN} uid add ${uidsBash.join(' ')}`);
                    showToast(`${appsToSave.size} apps added`);
                } catch { showToast(translate('error_blocking') || 'Error'); }
                await loadExclusions();
            }
        } else {
            const manualUid = await getManualUid();
            if (manualUid && /^\d+$/.test(manualUid.trim())) {
                closeAppSelector();
                await addExclusion(manualUid.trim(), `UID: ${manualUid.trim()}`, 'System/Manual');
            } else if (manualUid) {
                showToast(translate('invalid_uid') || 'Invalid UID format');
            }
        }
    });

    document.getElementById('app-selector-modal')?.addEventListener('click', (e) => {
        if (e.target === e.currentTarget) {
            closeAppSelector();
            exitMultiSelectMode();
        }
    });

    document.getElementById('btn-close-modal')?.addEventListener('click', () => {
        closeAppSelector();
        exitMultiSelectMode();
    });

    document.getElementById('fab-add-exclusion')?.addEventListener('click', openAppSelector);

    attachPullToRefresh('.page-container', '.pull-to-refresh-indicator', 90, async () => { await refreshCurrentView(); },
    () => {
        const activeId = document.querySelector('.view-content.active')?.id;
        return activeId === 'view-modules' || activeId === 'view-exclusions';
    });

    attachPullToRefresh('#app-list-container', '#app-modal-refresh-indicator', 70, async () => {
        renderSkeletonList(document.getElementById('app-list-container'), 8);
        await ensureAppsCache(true);
        await filterAndRender(document.getElementById('app-search-input')?.value || '');
    });
}

function initScrollListener() {
    const pageContainer = document.querySelector('.page-container');
    if (pageContainer) {
        let isTicking = false;
        pageContainer.addEventListener('scroll', () => {
            if (!isTicking) {
                window.requestAnimationFrame(() => {
                    updateTopAppBar();
                    isTicking = false;
                });
                isTicking = true;
            }
        }, { passive: true });
    }
}

// Init
document.addEventListener('DOMContentLoaded', async () => {
    const driverReadyPromise = detectDriver().catch(() => false);
    await setAppLocale((localStorage.getItem('nm_locale') || navigator.language || 'en').split('-')[0], false);
    applyIcons();
    initNavigation();
    initDelegationAndAttach();
    initScrollListener();
    updateTopAppBar();
    ptrInitShapes();
    setDriverAvailable(await driverReadyPromise);
    viewLoadState['view-home'] = true;
    loadHome(readInitialModules);
    restoreThemeFromDisk();
    document.body.classList.remove('loading');

    try {
        if (driverAvailable) {
            if (!viewLoadState['view-modules']) { viewLoadState['view-modules'] = true; loadModules(readInitialModules); }
            if (!viewLoadState['view-exclusions']) { viewLoadState['view-exclusions'] = true; loadExclusions(); }
        }
        if (!viewLoadState['view-options']) { viewLoadState['view-options'] = true; loadOptions(); }
    } catch {}
});
