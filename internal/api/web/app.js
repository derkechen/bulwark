// 磐盾防护面板前端逻辑（原生 JS，零依赖）
// 认证：浏览器 Basic Auth（首次 API 调用触发登录框）；写操作携带 CSRF Token
(function () {
    'use strict';

    let csrfToken = '';
    let totpEnabled = false;
    let rulesCache = [];
    const $ = (id) => document.getElementById(id);

    // === API 调用封装 ===
    async function api(path, options) {
        options = options || {};
        const headers = options.headers || {};
        if (options.method && options.method !== 'GET') {
            headers['X-CSRF-Token'] = csrfToken;
            // 若已启用 TOTP，写操作携带顶栏动态口令
            if (totpEnabled) {
                const code = $('totp-code') ? $('totp-code').value.trim() : '';
                if (code) headers['X-TOTP'] = code;
            }
        }
        if (options.body) {
            headers['Content-Type'] = 'application/json';
        }
        const resp = await fetch(path, Object.assign({}, options, { headers: headers }));
        if (resp.status === 401) {
            toast('认证失败，请刷新页面重新登录', 'error');
            throw new Error('unauthorized');
        }
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
            if (resp.status === 403 && data.error && data.error.indexOf('TOTP') >= 0) {
                toast('动态口令校验失败，请重新填写顶栏「动态口令」', 'error');
            }
            throw new Error(data.error || ('HTTP ' + resp.status));
        }
        return data;
    }

    // === Toast 提示 ===
    function toast(msg, type) {
        const el = $('toast');
        el.textContent = msg;
        el.className = 'toast show' + (type ? ' ' + type : '');
        setTimeout(() => { el.className = 'toast'; }, 3000);
    }

    // === 工具函数 ===
    function repClass(score) {
        if (score >= 90) return 'rep-high';
        if (score >= 60) return 'rep-mid';
        return 'rep-low';
    }
    function esc(s) {
        return String(s == null ? '' : s).replace(/[&<>"']/g, (c) =>
            ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    }
    function fmtTime(s) {
        if (!s || s.indexOf('0001-01-01') === 0) return '—';
        return s.replace('T', ' ').substring(0, 19);
    }
    function kv(k, v) {
        return '<div class="kv"><span class="k">' + esc(k) + '</span><span class="v">' + esc(v) + '</span></div>';
    }

    // === 页面切换 ===
    function switchPage(page) {
        document.querySelectorAll('.nav-item').forEach((n) =>
            n.classList.toggle('active', n.dataset.page === page));
        document.querySelectorAll('.page').forEach((p) =>
            p.classList.toggle('active', p.id === 'page-' + page));
        const loaders = {
            dashboard: loadDashboard, bans: loadBans, observation: loadObservation,
            whitelist: loadWhitelist, rules: loadRules, geo: loadGeo, config: loadConfig, health: loadHealth
        };
        if (loaders[page]) loaders[page]();
    }

    // === 概览 ===
    async function loadDashboard() {
        try {
            const s = await api('/api/v1/stats');
            $('status-badge').textContent = '● ' + s.status;
            $('status-badge').className = 'badge badge-ok';
            $('version-badge').textContent = s.version + ' · ' + s.mode;

            const cards = [
                { label: '当前封禁', value: s.current_bans, cls: s.current_bans > 100 ? 'warn' : '' },
                { label: '跟踪 IP', value: s.tracked_ips, cls: '' },
                { label: '窗口事件', value: s.total_events, cls: '' },
                { label: '已解析行数', value: s.parsed, cls: 'ok' },
                { label: '内存占用', value: s.mem_alloc_mb.toFixed(1) + ' MB', cls: s.mem_alloc_mb > 50 ? 'warn' : 'ok' },
                { label: ' Goroutine', value: s.goroutines, cls: '' }
            ];
            $('stat-cards').innerHTML = cards.map((c) =>
                '<div class="card"><div class="label">' + c.label + '</div><div class="value ' + c.cls + '">' + esc(c.value) + '</div></div>'
            ).join('');

            // 攻击类型分布
            const dist = s.attack_dist || {};
            const entries = Object.entries(dist).sort((a, b) => b[1] - a[1]);
            const max = entries.length ? entries[0][1] : 1;
            $('attack-dist').innerHTML = entries.length ? entries.map(([name, count]) =>
                '<div class="dist-row"><span class="name">' + esc(name) + '</span>' +
                '<span class="bar-wrap"><span class="bar" style="width:' + (count / max * 100) + '%"></span></span>' +
                '<span class="count">' + count + '</span></div>'
            ).join('') : '<span class="hint">暂无封禁数据</span>';

            $('runtime-info').innerHTML =
                kv('运行时长', s.uptime) + kv('防火墙后端', s.backend) +
                kv('解析失败', s.parse_failed) + kv('丢弃行数', s.dropped) +
                kv('地域查询', s.geo_available ? '可用' : '不可用') +
                kv('自定义规则', s.rule_count) + kv('提交', s.commit || '—');
        } catch (e) { toast('加载概览失败: ' + e.message, 'error'); }
    }

    // === 封禁 ===
    async function loadBans() {
        try {
            const search = $('ban-search').value.trim();
            const bans = await api('/api/v1/bans' + (search ? '?search=' + encodeURIComponent(search) : ''));
            const tbody = $('bans-tbody');
            if (!bans.length) {
                tbody.innerHTML = '<tr><td colspan="7" class="empty">暂无封禁记录</td></tr>';
                return;
            }
            tbody.innerHTML = bans.map((b) =>
                '<tr><td>' + esc(b.ip) + '</td><td>' + esc(b.reason) + '</td>' +
                '<td>' + esc(b.country || '—') + '</td>' +
                '<td class="' + repClass(b.reputation) + '">' + (b.reputation != null ? b.reputation.toFixed(0) : '—') + '</td>' +
                '<td>' + fmtTime(b.created_at) + '</td>' +
                '<td>' + (b.expires_at && b.expires_at.indexOf('0001') !== 0 ? (b.expired ? '已过期' : fmtTime(b.expires_at)) : '永久') + '</td>' +
                '<td><button class="btn btn-sm btn-danger" onclick="window.__unban(\'' + esc(b.ip) + '\')">解封</button></td></tr>'
            ).join('');
        } catch (e) { toast('加载封禁列表失败: ' + e.message, 'error'); }
    }

    window.__unban = async function (ip) {
        if (!confirm('确认解封 ' + ip + '？')) return;
        try {
            await api('/api/v1/bans/' + encodeURIComponent(ip), { method: 'DELETE' });
            toast('已解封 ' + ip, 'success');
            loadBans();
        } catch (e) { toast('解封失败: ' + e.message, 'error'); }
    };

    async function manualBan() {
        const ip = $('manual-ip').value.trim();
        if (!ip) { toast('请输入 IP 地址', 'error'); return; }
        try {
            await api('/api/v1/bans', {
                method: 'POST',
                body: JSON.stringify({ ip: ip, reason: $('manual-reason').value.trim() || '手动封禁', ttl: $('manual-ttl').value.trim() })
            });
            toast('已封禁 ' + ip, 'success');
            $('manual-ip').value = ''; $('manual-reason').value = ''; $('manual-ttl').value = '';
            loadBans();
        } catch (e) { toast('封禁失败: ' + e.message, 'error'); }
    }

    // === 观察列表 ===
    async function loadObservation() {
        try {
            const obs = await api('/api/v1/observation');
            const tbody = $('obs-tbody');
            if (!obs.length) {
                tbody.innerHTML = '<tr><td colspan="10" class="empty">暂无可疑 IP</td></tr>';
                return;
            }
            tbody.innerHTML = obs.map((o) =>
                '<tr><td>' + esc(o.ip) + '</td><td>' + o.total_hits + '</td><td>' + o.status_4xx + '</td>' +
                '<td>' + o.status_5xx + '</td><td>' + o.evil_paths + '</td><td>' + o.login_hits + '</td>' +
                '<td class="' + repClass(o.reputation) + '">' + o.reputation.toFixed(0) + '</td>' +
                '<td>' + esc(o.level) + '</td><td>' + esc(o.country || '—') + '</td>' +
                '<td><button class="btn btn-sm btn-danger" onclick="window.__banObs(\'' + esc(o.ip) + '\')">封禁</button></td></tr>'
            ).join('');
        } catch (e) { toast('加载观察列表失败: ' + e.message, 'error'); }
    }

    window.__banObs = async function (ip) {
        if (!confirm('确认封禁 ' + ip + '？')) return;
        try {
            await api('/api/v1/bans', { method: 'POST', body: JSON.stringify({ ip: ip, reason: '观察列表手动封禁', ttl: '72h' }) });
            toast('已封禁 ' + ip, 'success');
            loadObservation();
        } catch (e) { toast('封禁失败: ' + e.message, 'error'); }
    };

    // === 白名单 ===
    async function loadWhitelist() {
        try {
            const data = await api('/api/v1/whitelist');
            const list = data.whitelist || [];
            const tbody = $('wl-tbody');
            if (!list.length) {
                tbody.innerHTML = '<tr><td colspan="5" class="empty">暂无白名单条目</td></tr>';
                return;
            }
            const srcLabel = { builtin: '内置', custom: '配置', dynamic: '运行时' };
            tbody.innerHTML = list.map((w) =>
                '<tr><td>' + esc(w.ip) + '</td>' +
                '<td>' + esc(srcLabel[w.source] || w.source) + '</td>' +
                '<td>' + esc(w.reason || '—') + '</td>' +
                '<td>' + (w.created_at ? fmtTime(w.created_at) : '—') + '</td>' +
                '<td>' + (w.removable
                    ? '<button class="btn btn-sm btn-danger" onclick="window.__removeWl(\'' + esc(w.ip) + '\')">移除</button>'
                    : '<span class="hint">只读</span>') + '</td></tr>'
            ).join('');
        } catch (e) { toast('加载白名单失败: ' + e.message, 'error'); }
    }

    window.__removeWl = async function (ip) {
        if (!confirm('确认从白名单移除 ' + ip + '？')) return;
        try {
            await api('/api/v1/whitelist?ip=' + encodeURIComponent(ip), { method: 'DELETE' });
            toast('已移除 ' + ip, 'success');
            loadWhitelist();
        } catch (e) { toast('移除失败: ' + e.message, 'error'); }
    };

    async function addWhitelist() {
        const ip = $('wl-ip').value.trim();
        if (!ip) { toast('请输入 IP 或 CIDR', 'error'); return; }
        try {
            const res = await api('/api/v1/whitelist', {
                method: 'POST',
                body: JSON.stringify({ ip: ip, reason: $('wl-reason').value.trim() })
            });
            toast(res.unbanned ? ('已加白 ' + ip + ' 并解除其封禁') : ('已加白 ' + ip), 'success');
            $('wl-ip').value = ''; $('wl-reason').value = '';
            loadWhitelist();
        } catch (e) { toast('加白失败: ' + e.message, 'error'); }
    }

    // === 规则 ===
    async function loadRules() {
        try {
            const data = await api('/api/v1/rules');
            rulesCache = data.rules || [];
            $('rules-count').textContent = '共 ' + data.count + ' 条规则';
            const editable = !!data.editable;
            $('rule-new').style.display = editable ? '' : 'none';
            $('rules-editable-hint').style.display = editable ? 'none' : '';
            const tbody = $('rules-tbody');
            if (!rulesCache.length) {
                tbody.innerHTML = '<tr><td colspan="9" class="empty">' +
                    (editable ? '暂无自定义规则，点击「新建规则」添加' : '暂无自定义规则（配置 rules.file 后可编辑）') + '</td></tr>';
                return;
            }
            tbody.innerHTML = rulesCache.map((r, idx) => {
                const actionTag = r.Action === 'ban' ? 'tag-ban' : (r.Action === 'throttle' ? 'tag-throttle' : 'tag-log');
                const ops = editable ? (
                    '<button class="btn btn-sm" onclick="window.__editRule(' + idx + ')">编辑</button> ' +
                    '<button class="btn btn-sm" onclick="window.__toggleRule(' + idx + ',' + (!r.Enabled) + ')">' + (r.Enabled ? '禁用' : '启用') + '</button> ' +
                    '<button class="btn btn-sm btn-danger" onclick="window.__deleteRule(' + idx + ')">删除</button>'
                ) : '<span class="hint">只读</span>';
                return '<tr><td>' + esc(r.Name) + '</td><td>' + esc(r.Type) + '</td><td>' + r.Threshold + '</td>' +
                    '<td>' + esc(r.Window) + '</td><td><span class="tag ' + actionTag + '">' + esc(r.Action) + '</span></td>' +
                    '<td>' + esc(r.TTL) + '</td><td>' + r.Severity + '</td><td>' + (r.Enabled ? '✅' : '—') + '</td>' +
                    '<td class="ops">' + ops + '</td></tr>';
            }).join('');
        } catch (e) { toast('加载规则失败: ' + e.message, 'error'); }
    }

    async function testRule() {
        try {
            const res = await api('/api/v1/rules/test', {
                method: 'POST',
                body: JSON.stringify({
                    ip: '1.2.3.4', path: $('test-path').value.trim(),
                    user_agent: $('test-ua').value.trim(), status: parseInt($('test-status').value) || 0, method: 'GET'
                })
            });
            $('test-result').textContent = JSON.stringify(res, null, 2);
        } catch (e) { $('test-result').textContent = '测试失败: ' + e.message; }
    }

    // === 规则可视化编辑 ===
    function openRuleEditor(rule) {
        const editing = !!rule;
        $('rule-editor-title').textContent = editing ? ('编辑规则：' + rule.Name) : '新建规则';
        $('re-name').value = editing ? rule.Name : '';
        $('re-name').readOnly = editing; // 名称为主键，编辑时不可改
        $('re-type').value = editing ? rule.Type : 'path';
        $('re-action').value = editing ? rule.Action : 'ban';
        $('re-threshold').value = editing ? rule.Threshold : '';
        $('re-window').value = editing ? rule.Window : '';
        $('re-ttl').value = editing ? rule.TTL : '';
        $('re-severity').value = editing ? rule.Severity : '';
        const m = (editing && rule.Match) ? rule.Match : {};
        $('re-paths').value = (m.Paths || []).join(',');
        $('re-ua').value = (m.UserAgents || []).join(',');
        $('re-status').value = (m.Status || []).join(',');
        $('re-methods').value = (m.Methods || []).join(',');
        $('re-enabled').checked = editing ? !!rule.Enabled : true;
        $('rule-editor').style.display = '';
        $('re-name').focus();
    }

    function cancelRuleEdit() {
        $('rule-editor').style.display = 'none';
        $('re-name').readOnly = false;
    }

    // 逗号分隔字符串 → 去空数组
    function splitList(s) {
        return s.split(',').map((x) => x.trim()).filter((x) => x.length > 0);
    }
    function splitIntList(s) {
        return s.split(',').map((x) => parseInt(x.trim())).filter((x) => !isNaN(x));
    }

    async function saveRule() {
        const name = $('re-name').value.trim();
        if (!name) { toast('请填写规则名称', 'error'); return; }
        const rule = {
            Name: name,
            Enabled: $('re-enabled').checked,
            Type: $('re-type').value,
            Match: {
                Paths: splitList($('re-paths').value),
                UserAgents: splitList($('re-ua').value),
                Status: splitIntList($('re-status').value),
                Methods: splitList($('re-methods').value)
            },
            Threshold: parseInt($('re-threshold').value) || 1,
            Window: $('re-window').value.trim(),
            Action: $('re-action').value,
            TTL: $('re-ttl').value.trim(),
            Severity: parseInt($('re-severity').value) || 3
        };
        try {
            await api('/api/v1/rules', { method: 'POST', body: JSON.stringify(rule) });
            toast('规则已保存：' + name, 'success');
            cancelRuleEdit();
            loadRules();
        } catch (e) { toast('保存规则失败: ' + e.message, 'error'); }
    }

    window.__editRule = function (idx) {
        if (rulesCache[idx]) openRuleEditor(rulesCache[idx]);
    };
    window.__toggleRule = async function (idx, enabled) {
        const rule = rulesCache[idx];
        if (!rule) return;
        try {
            await api('/api/v1/rules/toggle', { method: 'POST', body: JSON.stringify({ name: rule.Name, enabled: enabled }) });
            toast((enabled ? '已启用：' : '已禁用：') + rule.Name, 'success');
            loadRules();
        } catch (e) { toast('操作失败: ' + e.message, 'error'); }
    };
    window.__deleteRule = async function (idx) {
        const rule = rulesCache[idx];
        if (!rule) return;
        if (!confirm('确认删除规则「' + rule.Name + '」？')) return;
        try {
            await api('/api/v1/rules?name=' + encodeURIComponent(rule.Name), { method: 'DELETE' });
            toast('已删除：' + rule.Name, 'success');
            loadRules();
        } catch (e) { toast('删除失败: ' + e.message, 'error'); }
    };

    // === 归属地 ===
    async function loadGeo() {
        try {
            const st = await api('/api/v1/geo');
            $('geo-status').innerHTML =
                kv('引擎状态', st.available ? '可用' : '不可用（xdb 未加载）') +
                kv('缓存 IP 数', st.cached_ips != null ? st.cached_ips : 0);
        } catch (e) { toast('加载地域状态失败: ' + e.message, 'error'); }
    }

    async function geoLookup() {
        const ip = $('geo-ip').value.trim();
        if (!ip) { toast('请输入 IP', 'error'); return; }
        try {
            const g = await api('/api/v1/geo/' + encodeURIComponent(ip));
            $('geo-result').innerHTML =
                kv('IP', g.ip) + kv('国家', g.country || '—') + kv('省份', g.province || '—') +
                kv('城市', g.city || '—') + kv('ISP', g.isp || '—') + kv('完整归属地', g.display);
        } catch (e) { $('geo-result').innerHTML = kv('错误', e.message); }
    }

    // 手动刷新归属地数据库（POST /api/v1/geo/refresh）
    async function refreshGeo() {
        try {
            toast('正在更新归属地数据库...', 'info');
            await api('/api/v1/geo/refresh', { method: 'POST' });
            toast('归属地数据库已更新', 'success');
            loadGeo();
        } catch (e) { toast('更新失败: ' + e.message, 'error'); }
    }

    // === 配置 ===
    async function loadConfig() {
        try {
            const cfg = await api('/api/v1/config');
            $('config-json').textContent = JSON.stringify(cfg, null, 2);
            const e = cfg.edit || {};
            const set = (id, v) => { const el = $(id); if (el != null && v != null) el.value = v; };
            const chk = (id, v) => { const el = $(id); if (el != null) el.checked = !!v; };
            set('cfg-web-listen', e.web_listen);
            set('cfg-auth-user', e.auth_user);
            set('cfg-detection-window', e.detection_window);
            set('cfg-log-level', e.log_level);
            set('cfg-default-ttl', e.default_ttl);
            set('cfg-max-ttl', e.max_ttl);
            set('cfg-fw-backend', e.fw_backend);
            set('cfg-fw-chain', e.fw_chain);
            set('cfg-rl-rate', e.ratelimit_rate);
            set('cfg-rl-burst', e.ratelimit_burst);
            set('cfg-geo-interval', e.geo_interval);
            set('cfg-max-mem', e.max_memory_mb);
            set('cfg-rules-file', e.rules_file);
            chk('cfg-adaptive', e.adaptive_threshold);
            chk('cfg-reputation', e.reputation_enabled);
            chk('cfg-rl-enabled', e.ratelimit_enabled);
            chk('cfg-rules-reload', e.rules_auto_reload);
            chk('cfg-geo-update', e.geo_auto_update);
        } catch (e) { toast('加载配置失败: ' + e.message, 'error'); }
        loadTOTPStatus();
    }

    // 保存配置表单（PUT /api/v1/config，写操作自动携带 TOTP）
    async function saveConfig() {
        const num = (id) => { const v = $(id).value.trim(); return v === '' ? null : parseInt(v, 10); };
        const str = (id) => $(id).value.trim();
        const body = {
            web_listen: str('cfg-web-listen'),
            auth_user: str('cfg-auth-user'),
            detection_window: str('cfg-detection-window'),
            log_level: str('cfg-log-level'),
            default_ttl: str('cfg-default-ttl'),
            max_ttl: str('cfg-max-ttl'),
            fw_backend: str('cfg-fw-backend'),
            fw_chain: str('cfg-fw-chain'),
            geo_interval: str('cfg-geo-interval'),
            rules_file: str('cfg-rules-file'),
            ratelimit_rate: num('cfg-rl-rate'),
            ratelimit_burst: num('cfg-rl-burst'),
            max_memory_mb: num('cfg-max-mem'),
            adaptive_threshold: $('cfg-adaptive').checked,
            reputation_enabled: $('cfg-reputation').checked,
            ratelimit_enabled: $('cfg-rl-enabled').checked,
            rules_auto_reload: $('cfg-rules-reload').checked,
            geo_auto_update: $('cfg-geo-update').checked,
        };
        try {
            await api('/api/v1/config', { method: 'PUT', body: JSON.stringify(body) });
            toast('配置已保存并热加载', 'success');
            loadConfig();
        } catch (e) { toast('保存配置失败: ' + e.message, 'error'); }
    }

    // === TOTP 二次验证 ===
    async function loadTOTPStatus() {
        try {
            const st = await api('/api/v1/auth/totp/status');
            totpEnabled = !!st.enabled;
            $('totp-code').style.display = totpEnabled ? '' : 'none';
            $('totp-status').innerHTML = kv('当前状态', totpEnabled ? '已启用（写操作需动态口令）' : '未启用');
            $('totp-enable-bar').style.display = totpEnabled ? 'none' : '';
            $('totp-disable-area').style.display = totpEnabled ? '' : 'none';
            $('totp-provision').style.display = 'none';
        } catch (e) { /* 状态获取失败不阻断配置页 */ }
    }

    async function setupTOTP() {
        try {
            const res = await api('/api/v1/auth/totp/setup', { method: 'POST' });
            $('totp-secret').textContent = res.secret;
            $('totp-uri').textContent = res.uri;
            $('totp-provision').style.display = '';
            $('totp-enable-bar').style.display = 'none';
            $('totp-confirm-code').value = '';
            $('totp-confirm-code').focus();
            toast('已生成密钥，请用验证器录入后输入口令确认', 'success');
        } catch (e) { toast('生成密钥失败: ' + e.message, 'error'); }
    }

    async function confirmTOTP() {
        const code = $('totp-confirm-code').value.trim();
        if (code.length !== 6) { toast('请输入 6 位动态口令', 'error'); return; }
        try {
            await api('/api/v1/auth/totp/confirm', { method: 'POST', body: JSON.stringify({ code: code }) });
            toast('TOTP 已启用', 'success');
            loadTOTPStatus();
        } catch (e) { toast('确认失败: ' + e.message, 'error'); }
    }

    function cancelTOTPSetup() {
        $('totp-provision').style.display = 'none';
        $('totp-enable-bar').style.display = totpEnabled ? 'none' : '';
    }

    async function disableTOTP() {
        const code = $('totp-disable-code').value.trim();
        if (code.length !== 6) { toast('请输入 6 位动态口令', 'error'); return; }
        if (!confirm('确认关闭 TOTP 二次验证？')) return;
        try {
            await api('/api/v1/auth/totp/disable', { method: 'POST', body: JSON.stringify({ code: code }) });
            toast('TOTP 已关闭', 'success');
            $('totp-disable-code').value = '';
            loadTOTPStatus();
        } catch (e) { toast('关闭失败: ' + e.message, 'error'); }
    }

    // === 诊断 ===
    async function loadHealth() {
        try {
            const h = await api('/api/v1/health');
            $('health-info').innerHTML = Object.entries(h).map(([k, v]) => kv(k, v)).join('');
        } catch (e) { toast('加载诊断失败: ' + e.message, 'error'); }
    }

    // === 初始化 ===
    async function init() {
        // 绑定导航
        document.querySelectorAll('.nav-item').forEach((n) =>
            n.addEventListener('click', (e) => { e.preventDefault(); switchPage(n.dataset.page); }));
        // 绑定按钮
        $('ban-refresh').onclick = loadBans;
        $('ban-search').onkeyup = (e) => { if (e.key === 'Enter') loadBans(); };
        $('manual-ban').onclick = manualBan;
        $('obs-refresh').onclick = loadObservation;
        $('wl-refresh').onclick = loadWhitelist;
        $('wl-add').onclick = addWhitelist;
        $('rules-refresh').onclick = loadRules;
        $('test-run').onclick = testRule;
        // 规则可视化编辑
        $('rule-new').onclick = () => openRuleEditor(null);
        $('rule-save').onclick = saveRule;
        $('rule-cancel').onclick = cancelRuleEdit;
        // TOTP 二次验证
        $('totp-setup').onclick = setupTOTP;
        $('totp-confirm').onclick = confirmTOTP;
        $('totp-cancel').onclick = cancelTOTPSetup;
        $('totp-disable').onclick = disableTOTP;
        $('geo-lookup').onclick = geoLookup;
                $('geo-refresh').onclick = refreshGeo;
        $('config-refresh').onclick = loadConfig;
                $('config-save').onclick = saveConfig;
        $('health-refresh').onclick = loadHealth;

        // 获取 CSRF token + TOTP 状态（触发 Basic Auth 登录）
        try {
            const info = await api('/api/v1/auth/info');
            csrfToken = info.csrf_token || '';
            totpEnabled = !!info.totp_enabled;
            $('totp-code').style.display = totpEnabled ? '' : 'none';
        } catch (e) {
            toast('初始化认证失败: ' + e.message, 'error');
        }
        switchPage('dashboard');
        // 概览每 10 秒自动刷新
        setInterval(() => {
            if ($('page-dashboard').classList.contains('active')) loadDashboard();
        }, 10000);
    }

    document.addEventListener('DOMContentLoaded', init);
})();
