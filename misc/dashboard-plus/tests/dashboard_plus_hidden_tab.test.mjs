/*
 * Copyright (C) 2027 Claudio Guareschi <cguareschimd@gmail.com>
 * All rights reserved.
 */

/* What the widgets do in a hidden tab, with the real DashboardPlusCommon.js. */

import assert from 'node:assert/strict';
import {afterEach, beforeEach, mock, test} from 'node:test';
import {loadBrowserWidget} from '../../../tools/browser-widget-test.mjs';

class FakeEventSource extends EventTarget {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSED = 2;
    static all = [];
    constructor(url) {
        super();
        Object.assign(this, {url, readyState: 0});
        FakeEventSource.all.push(this);
    }
    close() { this.readyState = 2; }
    connect() {
        this.readyState = 1;
        this.onopen?.();
        this.dispatchEvent(new Event('open'));
    }
    send(data) {
        const event = Object.assign(new Event('message'), {data: JSON.stringify(data)});
        this.dispatchEvent(event);
        return this.onmessage?.(event);
    }
    static get live() { return FakeEventSource.all.filter(source => source.readyState !== 2); }
}

// the stream handling of OPNsense 26.7's BaseWidget
class CoreBaseWidget {
    constructor(config = {}) {
        Object.assign(this, {config, id: 'w', translations: {}, eventSource: null, eventSourceUrl: null,
            eventSourceRetryCount: 0, timeoutPeriod: 5000, retryLimit: 3});
    }
    setWidgetConfig(config) { this.config.widget = config; }
    onWidgetClose() { this.closeEventSource(); }
    onVisibilityChanged(visible) {
        if (this.eventSourceUrl !== null) {
            if (visible) this.openEventSource(this.eventSourceUrl, this.eventSourceOnData);
            else if (this.eventSource !== null) this.closeEventSource();
        }
    }
    openEventSource(url, onMessage) {
        this.closeEventSource();
        if (this.eventSourceRetryCount >= this.retryLimit) return;
        this.eventSourceUrl = url;
        this.eventSourceOnData = onMessage;
        this.eventSource = new EventSource(url);
        const timeoutHandler = setTimeout(() => {
            this.closeEventSource();
            this.eventSourceRetryCount++;
            this.openEventSource(url, onMessage);
        }, this.timeoutPeriod);
        this.eventSource.onopen = () => {
            clearTimeout(timeoutHandler);
            this.eventSourceRetryCount = 0;
        };
        this.eventSource.onmessage = onMessage;
    }
    closeEventSource() {
        this.eventSource?.close();
        this.eventSource = null;
    }
}

globalThis.EventSource = FakeEventSource;
globalThis.document = Object.assign(new EventTarget(), {hidden: false});
globalThis.window = globalThis;
globalThis.$ = () => ({text() { return this; }, off() { return this; }});
const load = name => loadBrowserWidget(
    new URL(`../src/opnsense/www/js/widgets/DashboardPlus${name}.js`, import.meta.url), {realCommon: true, base: CoreBaseWidget}
);
const widgetClasses = [];
for (const name of ['Traffic', 'SystemMetrics', 'DnsHealth', 'FirewallLogs', 'QuickAssist', 'Carp', 'Services']) {
    widgetClasses.push(await load(name));  // one at a time: loading borrows the global BaseWidget
}
const [Traffic, Metrics, Dns, Logs, QuickAssist, Carp, Services] = widgetClasses;

const KEEP = {background_history: true};
function setHidden(hidden, ...widgets) {
    document.hidden = hidden;
    document.dispatchEvent(new Event('visibilitychange'));
    widgets.forEach(widget => widget.onVisibilityChanged(!hidden));
}
const settle = async () => { for (let n = 0; n < 10; n++) await Promise.resolve(); };

beforeEach(() => mock.timers.enable({apis: ['setTimeout', 'setInterval', 'Date'], now: 1_800_000_000_000}));
afterEach(() => {
    mock.timers.reset();
    document.hidden = false;
    FakeEventSource.all = [];
    delete window.dashboardPlusRequests;
});

function trafficWidget(config) {
    const widget = new Traffic({widget: config});
    const data = [];
    const chart = {updates: 0, config: {data: {datasets: [{intf: 'wan', direction: 'inbytes', data, lastTime: Date.now() / 1000}]}},
        update() { this.updates++; }, destroy() {}};
    widget.charts = {wan: chart};
    widget.buildPromise = Promise.resolve();
    widget.openEventSource('/traffic', widget._onMessage.bind(widget));
    FakeEventSource.live[0].connect();
    const run = async (seconds, bytes = 125) => {
        for (let n = 0; n < seconds; n++) {
            mock.timers.tick(1000);
            await FakeEventSource.live[0]?.send({time: Date.now() / 1000, interfaces: {wan: {inbytes: bytes}}});
        }
    };
    return {widget, data, chart, run};
}

test('a hidden tab closes the streams, and the graph shows a gap, not a drop to zero', async () => {
    const {widget, data, run} = trafficWidget({});
    await run(1, 0);  // the baseline of the first connection: nothing to draw
    assert.deepEqual(data, []);
    await run(5);
    assert.deepEqual(data.map(point => point.y), [1000, 1000, 1000, 1000, 1000]);
    setHidden(true, widget);
    assert.equal(FakeEventSource.live.length, 0);
    mock.timers.tick(20000);
    setHidden(false, widget);
    FakeEventSource.live[0].connect();
    await run(1, 0);  // PF's counters start from the new stream's own first read
    await run(2);
    assert.deepEqual(data.slice(5).map(point => point.y), [null, 1000, 1000]);
});

test('Traffic Graph+ keeps one stream and its time window when told to, and draws once on return', async () => {
    const {widget, data, chart, run} = trafficWidget(KEEP);
    await run(3);
    const [stream] = FakeEventSource.live;
    const updates = chart.updates;
    setHidden(true, widget);
    await run(600);
    assert.deepEqual(FakeEventSource.live, [stream]);
    assert.equal(chart.updates, updates);
    assert.ok(data.length >= 70 && data.length <= 72, `${data.length} points kept`);
    assert.ok(data.every((point, n) => point.y === 1000 && (!n || point.x - data[n - 1].x === 1000)));
    setHidden(false, widget);
    assert.deepEqual(FakeEventSource.live, [stream]);
    assert.equal(chart.updates, updates + 1);
    for (let n = 0; n < 10; n++) {
        setHidden(n % 2 === 0, widget);
    }
    assert.equal(FakeEventSource.all.length, 1);
});

test('a kept stream that went silent, as after the computer slept, is opened again', async () => {
    const {widget, run} = trafficWidget(KEEP);
    await run(2);
    setHidden(true, widget);
    mock.timers.tick(60000);
    setHidden(false, widget);
    assert.equal(FakeEventSource.all.length, 2);
    assert.equal(FakeEventSource.live.length, 1);
});

test('a stream still connecting does not come back in a hidden tab or after the widget is removed', () => {
    for (const leave of [widget => setHidden(true, widget), widget => widget.onWidgetClose()]) {
        FakeEventSource.all = [];
        document.hidden = false;
        const widget = new Traffic({widget: {}});
        widget.openEventSource('/traffic', () => {});
        leave(widget);
        mock.timers.tick(30000);
        assert.equal(FakeEventSource.live.length, 0);
    }
    // the one that was only hidden opens when the tab is shown, also when it was made while hidden
    FakeEventSource.all = [];
    document.hidden = true;
    const widget = new Logs({widget: {}});
    widget.openEventSource('/log', () => {});
    assert.equal(FakeEventSource.all.length, 0);
    setHidden(false, widget);
    assert.equal(FakeEventSource.live.length, 1);
});

function metricsWidget(config, components) {
    const widget = new Metrics({widget: config});
    const series = () => ({data: [], append(at, value) { this.data.push([at, value]); },
        dropOldData(oldest, most) { while (this.data.length >= most && this.data[1][0] < oldest) this.data.shift(); }});
    Object.assign(widget, {currentConfig: {components}, cpuSeries: series(), temperatureSeries: series(), reads: 0});
    widget.ajaxCall = async () => {
        widget.reads++;
        return {status: 'ok', temperatures: [{temperature: '45.0'}, {temperature: '52.5'}, {temperature: 'n/a'}]};
    };
    widget.openEventSource('/cpu', event => widget._onCpu(JSON.parse(event.data).total));
    FakeEventSource.live[0].connect();
    widget.run = async seconds => {
        for (let n = 0; n < seconds; n++) {
            mock.timers.tick(1000);
            FakeEventSource.live[0]?.send({total: 20});
            await settle();
        }
    };
    return widget;
}

test('System Metrics+ keeps CPU and temperature, reading the sensors every ten seconds only if shown', async () => {
    const both = metricsWidget(KEEP, ['cpu', 'temperature']);
    setHidden(true, both);
    await both.run(300);
    assert.ok(both.reads >= 29 && both.reads <= 31, `${both.reads} reads`);
    assert.ok(both.cpuSeries.data.length <= 72 && both.temperatureSeries.data.length <= 72);
    assert.equal(both.temperatureSeries.data.at(-1)[1], 52.5);
    both.onWidgetClose();

    const cpu = metricsWidget(KEEP, ['cpu', 'memory']);
    setHidden(true, cpu);
    await cpu.run(30);
    assert.equal(cpu.reads, 0);
    assert.equal(cpu.cpuSeries.data.length, 30);
    cpu.onWidgetClose();

    document.hidden = false;
    const gauges = metricsWidget(KEEP, ['memory']);
    setHidden(true, gauges);
    assert.equal(FakeEventSource.live.length, 0);
});

test('System Metrics+ does not go on drawing a temperature it can no longer read', async () => {
    const widget = metricsWidget(KEEP, ['cpu', 'temperature']);
    setHidden(true, widget);
    await widget.run(5);
    widget.ajaxCall = async () => { throw new Error('down'); };
    await widget.run(60);
    assert.ok(Date.now() - widget.temperatureSeries.data.at(-1)[0] >= 20000);
    assert.equal(widget.cpuSeries.data.at(-1)[0], Date.now());
});

test('DNS Health+ reads nothing in a hidden tab and shows the average over that time on return', async () => {
    const widget = new Dns({widget: {}});
    let reads = 0;
    let queries = 1000;
    widget.loading = false;
    widget._renderMetrics = widget._renderQueryRate = () => {};
    widget.ajaxCall = async () => ({status: 'ok', queries, at: (reads++, Date.now() / 1000)});
    widget._startQueryRatePolling();
    const run = async (seconds, perSecond) => {
        for (let n = 0; n < seconds; n += 2) {
            queries += 2 * perSecond;
            mock.timers.tick(2000);
            await settle();
        }
    };
    await run(10, 5);
    assert.equal(widget.queryRateSamples.at(-1).ratePerSecond, 5);
    setHidden(true, widget);
    const before = reads;
    await run(40, 20);
    assert.equal(reads, before);
    setHidden(false, widget);
    await settle();
    assert.equal(reads, before + 1);
    const [start, end] = widget.queryRateSamples.slice(-2);
    assert.deepEqual([start.ratePerSecond, end.ratePerSecond], [20, 20]);
    assert.equal(end.at - start.at, 39999);
    // away for longer than the graph's minute: the average fills all of it
    setHidden(true, widget);
    await run(600, 3);
    setHidden(false, widget);
    await settle();
    assert.deepEqual(widget.queryRateSamples.map(sample => [Date.now() - sample.at, sample.ratePerSecond]), [[60000, 3], [0, 3]]);
    widget.onWidgetClose();
    await run(10, 1);
    assert.equal(reads, before + 2);
});

test('a removed widget is not refreshed when the tab is shown again', () => {
    for (const Widget of [QuickAssist, Carp, Services]) {
        const widget = new Widget({widget: {}});
        let ticks = 0;
        document.hidden = true;
        widget.onWidgetTick();          // skipped: due when the tab is shown
        widget.ajaxCall = async () => { ticks++; return {}; };
        widget.onWidgetClose();
        setHidden(false);
        assert.equal(ticks, 0, Widget.name);
    }
});

test('the option is off by default, on the two streamed graphs only', async () => {
    for (const Widget of [Traffic, Metrics]) {
        const widget = new Widget({widget: {}});
        widget.translations = {background_history: 'Keep history'};
        widget.ajaxCall = async () => ({interfaces: {}});
        const option = (await widget.getWidgetOptions()).background_history;
        assert.deepEqual([option.type, option.default, option.title], ['checkbox', false, 'Keep history']);
        assert.equal(widget.collectsWhileHidden(), false);
        widget.setWidgetConfig(KEEP);
        assert.equal(widget.collectsWhileHidden(), true);
    }
    assert.equal((await new Dns({widget: {}}).getWidgetOptions()).background_history, undefined);
});
