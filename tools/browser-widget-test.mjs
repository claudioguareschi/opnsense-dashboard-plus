/*
 * Copyright (C) 2026 Claudio Guareschi <cguareschimd@gmail.com>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

import {readFile} from 'node:fs/promises';

const COMMON_STUB = `
const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, character => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;'}[character]));
const renderTitle = () => {};
const ensureStyle = () => {};
const sharedRequest = (widget, url) => widget.ajaxCall(url);
const DashboardPlusWidget = Base => Base;
const fill = (template, values) => String(template).replace(/\\{(\\w+)\\}/g, (match, name) => (name in values ? String(values[name]) : match));
const mergeOrder = (order, selected) => {
    const current = [...new Set(Array.isArray(order) ? order : [])];
    const wanted = [...new Set(Array.isArray(selected) ? selected : [])];
    return [...current.filter(item => wanted.includes(item)), ...wanted.filter(item => !current.includes(item))];
};
const usageColor = percent => (percent >= 80 ? 'danger' : percent >= 50 ? 'warning' : 'success');
const makeSortable = () => {};
const isDragging = () => false;
const isEditMode = () => false;
const watchEditMode = () => () => {};
`;

const COMMON_IMPORT = /const \{[^}]+\}\s*=\s*await import\(`\.\/DashboardPlusCommon\.js\$\{new URL\(import\.meta\.url\)\.search\}`\);/;

/**
 * Load a browser widget in Node with only the shared widget primitives it uses in unit tests, or
 * (realCommon) with DashboardPlusCommon.js itself, over the given BaseWidget.
 */
export async function loadBrowserWidget(path, {realCommon = false, base = null} = {}) {
    globalThis.document ??= {hidden: false};
    const previousBaseWidget = globalThis.BaseWidget;
    const previousTableWidget = globalThis.BaseTableWidget;
    globalThis.BaseWidget = base ?? class {
        constructor(config = {}) {
            this.config = config;
            this.id = config.id || 'test-widget';
            this.translations = config.translations || {};
        }
    };
    globalThis.BaseTableWidget = class extends globalThis.BaseWidget {};
    try {
        const common = realCommon
            ? `data:text/javascript;base64,${(await readFile(new URL('./DashboardPlusCommon.js', path))).toString('base64')}` : null;
        const source = (await readFile(path, 'utf8')).replace(COMMON_IMPORT, statement => (common
            ? statement.replace(/await import\(.*\);$/, `await import(${JSON.stringify(common)});`) : COMMON_STUB));
        return (await import(`data:text/javascript;base64,${Buffer.from(source).toString('base64')}`)).default;
    } finally {
        globalThis.BaseWidget = previousBaseWidget;
        globalThis.BaseTableWidget = previousTableWidget;
    }
}
