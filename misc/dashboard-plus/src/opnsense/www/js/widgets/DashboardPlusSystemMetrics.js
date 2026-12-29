/*
 * Copyright (C) 2026 Claudio Guareschi <cguareschimd@gmail.com>
 * All rights reserved.
 */

const {escapeHtml, renderTitle, ensureStyle, fill, sharedRequest, DashboardPlusGraph, usageColor} =
    await import(`./DashboardPlusCommon.js${new URL(import.meta.url).search}`);

export default class DashboardPlusSystemMetrics extends DashboardPlusGraph(BaseWidget) {
    constructor(config) {
        super(config);
        this.tickTimeout = 10;
        this.configurable = true;
        this.cpuSeries = null;
        this.temperatureSeries = null;
        this.temperatureCelsius = null;
        this.charts = [];
        this.windowDuration = 60000;
        this.currentConfig = null;
    }

    getGridOptions() {
        return {sizeToContent: 420};
    }

    _createChart(canvasId, series, color, precision = 0, scale = {}) {
        const chart = new SmoothieChart({
            responsive: true,
            millisPerPixel: this._millisecondsPerPixel(canvasId),
            minValue: scale.minValue,
            maxValue: scale.maxValue,
            maxValueScale: scale.maxValueScale || 1,
            tooltip: true,
            labels: {
                fillStyle: Chart.defaults.color,
                // Match the dashboard text instead of Smoothie's default monospace.
                fontFamily: getComputedStyle(document.body).fontFamily,
                precision,
                fontSize: 11
            },
            grid: {
                strokeStyle: 'rgba(119,119,119,0.12)',
                verticalSections: 4,
                millisPerLine: this.windowDuration / 4,
                fillStyle: 'transparent'
            }
        });
        chart.streamTo(document.getElementById(canvasId), 1000);
        chart.addTimeSeries(series, {lineWidth: 3, strokeStyle: color, fillStyle: `${color}33`});
        this.charts.push({chart, canvasId});
    }

    _millisecondsPerPixel(canvasId) {
        const width = document.getElementById(canvasId)?.clientWidth || 500;
        return this.windowDuration / width;
    }

    _applyTimeWindow(config) {
        this.windowDuration = (parseInt(config.time_window, 10) || 60) * 1000;
        this.charts.forEach(({chart, canvasId}) => {
            chart.options.millisPerPixel = this._millisecondsPerPixel(canvasId);
            chart.options.grid.millisPerLine = this.windowDuration / 4;
        });
    }

    _formatTotalMemory(mebibytes) {
        return mebibytes >= 1024
            ? `${(mebibytes / 1024).toFixed(1)} GiB`
            : `${mebibytes} MiB`;
    }

    _formatKiB(kibibytes) {
        if (kibibytes >= 1024 * 1024) {
            return `${(kibibytes / (1024 * 1024)).toFixed(1)} GiB`;
        }
        if (kibibytes >= 1024) {
            return `${(kibibytes / 1024).toFixed(1)} MiB`;
        }
        return `${kibibytes} KiB`;
    }

    _compactNumber(value) {
        return new Intl.NumberFormat(undefined, {notation: 'compact', maximumSignificantDigits: 3}).format(value);
    }

    // Used and total in the unit that suits the total, e.g. "1.8 / 8.0 GiB".
    _formatKiBPair(usedKiB, totalKiB) {
        const units = [['GiB', 1024 * 1024], ['MiB', 1024], ['KiB', 1]];
        const [unit, size] = units.find(([, size]) => totalKiB >= size) || units[units.length - 1];
        const digits = size === 1 ? 0 : 1;
        return `${usedKiB > 0 ? (usedKiB / size).toFixed(digits) : 0} / ${(totalKiB / size).toFixed(digits)} ${unit}`;
    }

    _gaugeMarkup(component, label, extra = '') {
        // A 270 degree ring; the fill is the same arc drawn with a dash of the used percentage.
        const arc = 'M 23.13 76.87 A 38 38 0 1 1 76.87 76.87';
        // the arc's color is the theme's (text-success, -warning, -danger), drawn in currentColor
        return `
            <div data-component="${component}" id="${this.id}-${component}-gauge" class="dashboard-plus-gauge">
                <svg viewBox="0 0 100 92" role="img" aria-label="${label}">
                    <path class="gauge-track" d="${arc}"/>
                    <path class="gauge-fill text-success" d="${arc}" pathLength="100" stroke-dasharray="0 100"/>
                    <text class="gauge-value" x="50" y="57" text-anchor="middle">--</text>
                </svg>
                <div class="gauge-label">${label}${extra}</div>
                <div class="gauge-detail"></div>
            </div>`;
    }

    _setGauge(component, percent, detail, tooltip) {
        const gauge = document.getElementById(`${this.id}-${component}-gauge`);
        if (!gauge) {
            return;
        }
        const clamped = Math.max(0, Math.min(percent, 100));
        const fill = gauge.querySelector('.gauge-fill');
        fill.setAttribute('stroke-dasharray', `${clamped} 100`);
        fill.setAttribute('class', `gauge-fill text-${this._usageColor(clamped)}`);
        gauge.querySelector('.gauge-value').textContent = `${percent.toFixed(0)}%`;
        gauge.querySelector('.gauge-detail').textContent = detail;
        gauge.title = tooltip;
    }

    // One row of gauges, or two when the row is too narrow for all of them.
    _layoutGauges() {
        const row = document.getElementById(`${this.id}-gauges`);
        if (!row) {
            return;
        }
        const visible = [...row.children].filter(gauge => gauge.style.display !== 'none').length;
        $(row).closest('section').toggle(visible > 0);
        const columns = visible > 2 && row.clientWidth < visible * 95 ? Math.ceil(visible / 2) : Math.max(visible, 1);
        row.style.gridTemplateColumns = `repeat(${columns}, 1fr)`;
    }

    /* The theme's colors for a usage: busy from 50%, critical from 80%. */
    _usageColor(percent) {
        return usageColor(percent);
    }

    _expandTemperatureScale(celsius) {
        const entry = this.charts.find(chart => chart.canvasId === `${this.id}-temperature-chart`);
        if (entry && celsius > entry.chart.options.maxValue) {
            entry.chart.options.maxValue = Math.ceil(celsius / 10) * 10;
        }
    }

    _componentNames() {
        return ['cpu', 'temperature', 'memory', 'states', 'mbufs', 'swap', 'filesystems'];
    }

    _applyComponentVisibility(config) {
        const components = config.components || this._componentNames();
        const markers = {
            cpu: `${this.id}-cpu-chart`,
            temperature: `${this.id}-temperature-chart`,
            memory: `${this.id}-memory-gauge`,
            states: `${this.id}-states-gauge`,
            mbufs: `${this.id}-mbufs-gauge`,
            swap: `${this.id}-swap-gauge`,
            filesystems: `${this.id}-filesystems`
        };
        Object.entries(markers).forEach(([component, marker]) => {
            $(`#${marker}`).closest('section, [data-component]').toggle(components.includes(component));
        });
        this._layoutGauges();
    }

    _renderFilesystems(devices) {
        const $container = $(`#${this.id}-filesystems`);
        if (!$container.length || !Array.isArray(devices)) {
            return;
        }
        const byMountpoint = new Map(devices.map(filesystem => [filesystem.mountpoint, filesystem]));
        $container.html(['/', '/tmp', '/var/log'].filter(mountpoint => byMountpoint.has(mountpoint)).map(mountpoint => {
            const filesystem = byMountpoint.get(mountpoint);
            const percent = Math.max(0, Math.min(parseFloat(filesystem.used_pct) || 0, 100));
            return `<div class="dashboard-plus-filesystem">
                <span>${escapeHtml(filesystem.mountpoint)}</span>
                <div>
                    <div class="progress dashboard-plus-bar"><div class="progress-bar progress-bar-${this._usageColor(percent)}" role="progressbar"
                        aria-valuenow="${percent}" aria-valuemin="0" aria-valuemax="100" style="width: ${percent}%;"></div></div>
                    <div class="dashboard-plus-filesystem-detail dashboard-plus-tabular">${escapeHtml(`${percent.toFixed(0)}% · ${filesystem.used} / ${filesystem.blocks} (${filesystem.type})`)}</div>
                </div>
            </div>`;
        }).join(''));
    }

    getMarkup() {
        ensureStyle();
        const heading = (title, value = '') => `<div class="dashboard-plus-inner"><div class="dashboard-plus-panel-head">
            <h3>${title}</h3>${value}</div></div>`;
        return $(`
            <div class="dashboard-plus-metrics">
                <section>
                    ${heading(this.translations.cpu, `<span id="${this.id}-cpu-current">--</span>`)}
                    <div id="${this.id}-cpu-load" class="dashboard-plus-metrics-load"></div>
                    <div class="canvas-container-noaspectratio dashboard-plus-chart"><canvas id="${this.id}-cpu-chart"></canvas></div>
                </section>
                <section>
                    ${heading(this.translations.temperature, `<span id="${this.id}-temperature-current">--</span>`)}
                    <div class="canvas-container-noaspectratio dashboard-plus-chart"><canvas id="${this.id}-temperature-chart"></canvas></div>
                </section>
                <section>
                    <div id="${this.id}-gauges" class="dashboard-plus-inner dashboard-plus-gauges">
                        ${this._gaugeMarkup('memory', this.translations.memory)}
                        ${this._gaugeMarkup('states', this.translations.states,
                            ` <a href="/ui/diagnostics/firewall/states" class="gauge-link">${this.translations.show_states}</a>`)}
                        ${this._gaugeMarkup('mbufs', this.translations.mbufs)}
                        ${this._gaugeMarkup('swap', this.translations.swap)}
                    </div>
                </section>
                <section>
                    ${heading(this.translations.filesystems)}
                    <div id="${this.id}-filesystems" class="dashboard-plus-inner dashboard-plus-filesystems"></div>
                </section>
            </div>
        `);
    }

    async onMarkupRendered() {
        renderTitle(this);
        this.fitToContent();
        this.currentConfig = await this.getWidgetConfig();
        if (this.closed) return;
        this._applyTimeWindow(this.currentConfig);
        this._applyComponentVisibility(this.currentConfig);
        this.cpuSeries = new TimeSeries();
        this.temperatureSeries = new TimeSeries();
        this._createChart(
            `${this.id}-cpu-chart`, this.cpuSeries, '#2ca02c', 0,
            {minValue: 0, maxValueScale: 1.15}
        );
        this._createChart(
            `${this.id}-temperature-chart`, this.temperatureSeries, '#d62728', 0,
            {minValue: 0, maxValue: 100}
        );

        this.openEventSource('/api/diagnostics/cpu_usage/stream', event => this._receiveCpu(event));
        if (document.hidden) this.onVisibilityChanged(false);
    }

    get backgroundHistory() {
        return super.backgroundHistory && this.currentConfig?.components?.some(k => k === 'cpu' || k === 'temperature');
    }

    onVisibilityChanged(visible) {
        if (this.closed) return;
        super.onVisibilityChanged(visible);
        for (const {chart} of this.charts) {
            if (visible) chart.start();
            else chart.stop();
        }
        if (visible) this._showReadings();
    }

    // Smoothie normally drops old points on paint. Bound both series while
    // drawing is stopped and start a fresh trace after a missing run of samples.
    _addSample(series, at, value) {
        if (!Number.isFinite(value)) return;
        const last = series.data.at(-1)?.[0];
        if (at < last || at - last > 3500) series.clear();
        series.append(at, value);
        const first = at - this.windowDuration - 10000;
        const rows = series.data;
        while (rows.length > 320 || (rows.length > 1 && rows[1][0] < first)) rows.shift();
    }

    _temperature(metrics) {
        const values = Array.isArray(metrics.temperatures)
            ? metrics.temperatures.map(r => parseFloat(r?.temperature)).filter(Number.isFinite) : [];
        this.temperatureCelsius = values.length ? Math.max(...values) : null;
        this.tempAt = Date.now();
        if (this.temperatureCelsius !== null) this._expandTemperatureScale(this.temperatureCelsius);
    }

    _showReadings() {
        if (this.closed || document.hidden) return;
        if (Number.isFinite(this.cpu)) {
            $(`#${this.id}-cpu-current`).text(`${this.cpu.toFixed(0)}%`);
        }
        const c = this.temperatureCelsius;
        $(`#${this.id}-temperature-current`).text(c === null || Date.now() - this.tempAt > 20000
            ? this.translations.unavailable : c.toFixed(1) + ' °C');
    }

    async _hiddenTemperature(now) {
        if (this.tempBusy || (now >= this.tempAttempt && now - this.tempAttempt < 10000) ||
                (now >= this.tempAt && now - this.tempAt < 9800)) return;
        this.tempBusy = true;
        this.tempAttempt = now;
        try {
            const metrics = await sharedRequest(this, '/api/dashboardplus/system/metrics');
            if (!this.closed && document.hidden && metrics?.status === 'ok') this._temperature(metrics);
        } catch {
            // Leave a gap if the sensor stays unavailable. Retry on the next interval.
        } finally {
            this.tempBusy = false;
        }
    }

    _receiveCpu(event) {
        if (this.historyPaused || event.target !== this.eventSource) return;
        const cpu = JSON.parse(event.data)?.total;
        if (!Number.isFinite(cpu)) return;
        const now = Date.now();
        this.cpu = cpu;
        this._addSample(this.cpuSeries, now, cpu);
        if (now >= this.tempAt && now - this.tempAt <= 20000) {
            this._addSample(this.temperatureSeries, now, this.temperatureCelsius);
        }
        // Use the stream as a clock when hidden timers are throttled.
        if (document.hidden && this.currentConfig.components.includes('temperature')) {
            this._hiddenTemperature(now);
        }
        this._showReadings();
    }

    async getWidgetOptions() {
        return {
            background_history: this.historyOption(),
            components: {
                title: this.translations.components,
                type: 'select_multiple',
                id: 'dashboard-plus-system-metrics-components',
                options: this._componentNames().map(component => ({
                    value: component,
                    label: this.translations[component]
                })),
                default: this._componentNames()
            },
            time_window: {
                title: this.translations.time_window,
                type: 'select',
                id: 'dashboard-plus-system-metrics-time-window',
                options: [
                    {value: '20', label: this.translations.seconds_20},
                    {value: '60', label: this.translations.minute_1},
                    {value: '300', label: this.translations.minutes_5}
                ],
                default: '60'
            }
        };
    }

    async onWidgetOptionsChanged() {
        // Read the options back through getWidgetConfig so an empty selection means the
        // defaults now, as it will after the dashboard reloads.
        this.currentConfig = await this.getWidgetConfig();
        this._applyTimeWindow(this.currentConfig);
        this._applyComponentVisibility(this.currentConfig);
        this.config.callbacks?.updateGrid?.();
    }

    onWidthChanged() {
        this._applyTimeWindow(this.currentConfig || {time_window: '60'});
        // Resize the backing stores now rather than on Smoothie's next frame, so the charts
        // are not drawn stretched while the column changes width.
        this.charts.forEach(({chart}) => chart.resize());
        this._layoutGauges();
    }

    onWidgetClose() {
        super.onWidgetClose();
        for (const {chart} of this.charts) {
            chart.stop();
            for (const entry of [...chart.seriesSet]) chart.removeTimeSeries(entry.timeSeries);
        }
        this.charts = [];
    }

    async onWidgetTick() {
        // One request for everything below, shared with Thermal Sensors+ and System Information+.
        const metrics = await sharedRequest(this, '/api/dashboardplus/system/metrics');
        if (this.closed) return;
        if (metrics?.status !== 'ok') {
            throw new Error('System metrics are unavailable');
        }
        // In MiB, computed as OPNsense's System Resources endpoint computes them.
        const memory = metrics.memory;
        if (memory) {
            const total = memory.total_mib;
            const pressureUsed = Math.max(0, memory.used_mib - (memory.arc_mib || 0));
            const percent = total > 0 ? (pressureUsed / total) * 100 : 0;
            this._setGauge('memory', percent, this._formatKiBPair(pressureUsed * 1024, total * 1024),
                fill(this.translations.used_count, {used: `${pressureUsed} MiB`, total: this._formatTotalMemory(total)}));
        }
        $(`#${this.id}-cpu-load`).text(`${this.translations.load}: ${metrics.load || this.translations.unavailable}`);

        this._temperature(metrics);
        this._showReadings();

        const stateCurrent = parseInt(metrics.states?.current, 10);
        const stateLimit = parseInt(metrics.states?.limit, 10);
        if (Number.isFinite(stateCurrent) && Number.isFinite(stateLimit) && stateLimit > 0) {
            const percent = (stateCurrent / stateLimit) * 100;
            this._setGauge('states', percent,
                `${this._compactNumber(stateCurrent)} / ${this._compactNumber(stateLimit)}`,
                fill(this.translations.states_count, {current: stateCurrent.toLocaleString(), limit: stateLimit.toLocaleString()}));
        }

        // Clusters in use against the cluster limit, as the core Mbuf widget reports it.
        // Mbufs, swap and filesystems are read on the firewall at most once a minute.
        const mbufCurrent = parseInt(metrics.mbufs?.current, 10);
        const mbufLimit = parseInt(metrics.mbufs?.limit, 10);
        if (Number.isFinite(mbufCurrent) && Number.isFinite(mbufLimit) && mbufLimit > 0) {
            const percent = (mbufCurrent / mbufLimit) * 100;
            this._setGauge('mbufs', percent,
                `${this._compactNumber(mbufCurrent)} / ${this._compactNumber(mbufLimit)}`,
                fill(this.translations.mbufs_count, {current: mbufCurrent.toLocaleString(), limit: mbufLimit.toLocaleString()}));
        }

        const swapDevices = Array.isArray(metrics.swap) ? metrics.swap : [];
        const swapTotal = swapDevices.reduce((total, device) => total + (parseInt(device.total, 10) || 0), 0);
        const swapUsed = swapDevices.reduce((total, device) => total + (parseInt(device.used, 10) || 0), 0);
        if (swapTotal > 0) {
            const percent = (swapUsed / swapTotal) * 100;
            this._setGauge('swap', percent, this._formatKiBPair(swapUsed, swapTotal),
                fill(this.translations.used_count, {used: this._formatKiB(swapUsed), total: this._formatKiB(swapTotal)}));
        }

        this._renderFilesystems(metrics.filesystems);
    }
}
