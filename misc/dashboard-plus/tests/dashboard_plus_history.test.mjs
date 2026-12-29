import assert from 'node:assert/strict';
import {afterEach, test} from 'node:test';

// Use the real DashboardPlusGraph mixin and the widget's own options and
// visibility hooks. Only the OPNsense base, document and transports are fake.
globalThis.BaseWidget = class {
    constructor(config) {
        this.config = {widget: config};
        this.translations = {};
    }
    setWidgetConfig(config) { this.config.widget = config; }
    openEventSource(url, callback) {
        this.url = url;
        this.callback = callback;
        this.eventSource = {readyState: 1, addEventListener() {}};
    }
    onVisibilityChanged(visible) {
        if (visible && this.url) this.openEventSource(this.url, this.callback);
        else this.eventSource = null;
    }
    onWidgetClose() { this.eventSource = null; }
};
globalThis.EventSource = {CONNECTING: 0, OPEN: 1, CLOSED: 2};
globalThis.window = {};
const load = async name => (await import('../src/opnsense/www/js/widgets/DashboardPlus' + name + '.js')).default;
const [Traffic, Metrics, Dns, Qat] = await Promise.all(['Traffic', 'SystemMetrics', 'DnsHealth', 'QuickAssist'].map(load));
const enabled = {background_history: true};
const widgets = [];
function make(Class, config = {}) {
    globalThis.document ??= Object.assign(new EventTarget(), {hidden: false});
    const w = new Class(config);
    widgets.push(w);
    return w;
}
function hide(w, hidden) {
    document.hidden = hidden;
    document.dispatchEvent(new Event('visibilitychange'));
    w.onVisibilityChanged(!hidden);
}
afterEach(() => {
    for (const w of widgets.splice(0)) w.onWidgetClose();
    delete globalThis.document;
    delete window.dashboardPlusRequests;
});

test('background history is an opt-in checkbox saved per graph, including existing layouts', async () => {
    for (const Class of [Traffic, Metrics, Dns, Qat]) {
        const w = make(Class);
        w.currentConfig = {components: ['cpu']};
        w.ajaxCall = async () => ({interfaces: {}});
        const option = (await w.getWidgetOptions()).background_history;
        assert.equal(w.configurable, true);
        assert.equal(option.type, 'checkbox');
        assert.equal(option.default, false);
        assert.equal(w.backgroundHistory, false);
        w.setWidgetConfig(enabled);
        assert.equal(w.backgroundHistory, true);
        assert.equal(make(Class).backgroundHistory, false);
        w.setWidgetConfig({background_history: false});
        assert.equal(w.backgroundHistory, false);
    }
});

test('traffic keeps one open or reconnecting stream and flushes only its rolling history', () => {
    const w = make(Traffic, enabled);
    w.openEventSource('/traffic', () => {});
    const source = w.eventSource;
    const data = [];
    w.currentConfig = enabled;
    w.windowDuration = 20000;
    w.charts.test = {
        data: {datasets: [{intf: 'wan', direction: 'inbytes', data, lastTime: 0}]},
        options: {plugins: {streaming: {}}}, update() {}, destroy() {}
    };
    hide(w, true);
    assert.equal(w.eventSource, source);
    const now = Date.now() / 1000;
    w.clockOffset = 0;
    for (let i = 100; i >= 0; --i) {
        w._queueTraffic({time: now - i, interfaces: {wan: {inbytes: 100}}});
    }
    assert.ok(w.pending.length <= 32);
    assert.equal(data.length, 0);
    source.readyState = EventSource.CONNECTING;
    hide(w, false);
    assert.equal(w.eventSource, source);
    assert.equal(data.at(-1).y, 800);
    assert.equal(data.at(-1).x - data.at(-2).x, 1000);
    assert.equal(w.pending.length, 0);
    w.setWidgetConfig({background_history: false});
    hide(w, true);
    assert.equal(w.eventSource, null);
    hide(w, false);
    assert.ok(w.eventSource && w.eventSource !== source);
});

test('System Metrics+ does not poll sensors for CPU alone or stream when only gauges are selected', async () => {
    const w = make(Metrics, enabled);
    w.currentConfig = {components: ['cpu']};
    w.cpuSeries = {data: [], append(x, y) { this.data.push([x, y]); }};
    w.openEventSource('/cpu', () => {});
    let reads = 0;
    w.ajaxCall = async () => {
        ++reads;
        return {status: 'ok', temperatures: [{temperature: '45'}, {temperature: '52'}]};
    };
    hide(w, true);
    const event = {target: w.eventSource, data: '{"total":23}'};
    w._receiveCpu(event);
    assert.equal(w.cpuSeries.data.at(-1)[1], 23);
    assert.equal(reads, 0);
    w.currentConfig.components = ['temperature'];
    w._receiveCpu(event);
    await Promise.resolve();
    assert.equal(w.temperatureCelsius, 52);
    assert.equal(reads, 1);
    w.currentConfig.components = ['memory'];
    hide(w, true);
    assert.equal(w.eventSource, null);
});

test('only the lightweight DNS counter runs in a hidden tab and late replies are ignored', async () => {
    const w = make(Dns);
    w.loading = false;
    const calls = [];
    let resolve;
    w.ajaxCall = url => {
        calls.push(url);
        return new Promise(done => { resolve = done; });
    };
    hide(w, true);
    await w._pollQueryRate();
    assert.deepEqual(calls, []);
    w.setWidgetConfig(enabled);
    await w.onWidgetTick();
    const poll = w._pollQueryRate();
    await w._pollQueryRate();
    assert.deepEqual(calls, ['/api/dashboardplus/dns/queries']);
    w.onWidgetClose();
    resolve({status: 'ok', queries: 100, at: 10});
    await poll;
    assert.equal(w.previousSample, null);
});

test('QuickAssist+ samples only known hardware and avoids hidden renders', async () => {
    const w = make(Qat, enabled);
    let reads = 0;
    w.ajaxCall = async () => {
        ++reads;
        return {sampled_at: 14, available: true, devices: [{unit: 0, requests: 20, responses: 20}]};
    };
    w._render = w._renderChart = () => assert.fail('hidden render');
    hide(w, true);
    await w.onWidgetTick();
    assert.equal(reads, 0);
    w._rates({sampled_at: 10, devices: [{unit: 0, requests: 4, responses: 4}]});
    await w.onWidgetTick();
    assert.equal(reads, 1);
    assert.equal(w.rateSamples.at(-1).y, 4);
});
