'use strict';
'require view';
'require ui';
'require rpc';
'require uci';
'require network';
'require firewall';

var callRcList = rpc.declare({ object: 'rc', method: 'list', params: ['name'] });
var callRcInit = rpc.declare({ object: 'rc', method: 'init', params: ['name', 'action'] });
var callUciSet = rpc.declare({ object: 'uci', method: 'set', params: ['config', 'section', 'values'] });
var callUciCommit = rpc.declare({ object: 'uci', method: 'commit', params: ['config'] });

var _npHttpPort = '8085';
var _npTlsPort = '8443';
var _npListenAddr = ':8085';
var _npTlsListenAddr = ':8443';
var API = '';

function extractPort(addr, fallback) {
	var s = String(addr || '').trim();
	if (!s) return fallback;
	if (/^\d+$/.test(s)) {
		var bare = parseInt(s, 10);
		return (bare >= 1 && bare <= 65535) ? String(bare) : fallback;
	}
	var idx = s.lastIndexOf(':');
	if (idx >= 0) {
		var p = s.slice(idx + 1).trim();
		if (/^\d+$/.test(p)) {
			var n = parseInt(p, 10);
			return (n >= 1 && n <= 65535) ? String(n) : fallback;
		}
	}
	return fallback;
}

function configureEndpoints(listenAddr, tlsListenAddr) {
	_npListenAddr = (listenAddr && String(listenAddr).trim()) || ':8085';
	_npTlsListenAddr = (tlsListenAddr && String(tlsListenAddr).trim()) || ':8443';
	_npHttpPort = extractPort(_npListenAddr, '8085');
	_npTlsPort = extractPort(_npTlsListenAddr, '8443');
	var host = window.location.hostname;
	if (host.indexOf(':') >= 0 && host.charAt(0) !== '[') host = '[' + host + ']';
	var proto = window.location.protocol;
	var apiPort = (proto === 'https:') ? _npTlsPort : _npHttpPort;
	API = proto + '//' + host + ':' + apiPort + '/api';
}

function buildPortalUrl(useHttps) {
	var host = window.location.hostname;
	if (host.indexOf(':') >= 0 && host.charAt(0) !== '[') host = '[' + host + ']';
	var proto = useHttps ? 'https:' : 'http:';
	var port = useHttps ? _npTlsPort : _npHttpPort;
	return proto + '//' + host + ':' + port + '/portal';
}

configureEndpoints(':8085', ':8443');

function getSessionToken() {
	try {
		var saved = window.sessionStorage.getItem('netpilot_session') || '';
		if (saved && !/^0+$/.test(saved)) return saved;
	} catch (e) {}
	if (typeof L !== 'undefined' && L.env && L.env.sessionid && !/^0+$/.test(L.env.sessionid)) {
		return L.env.sessionid;
	}
	if (typeof rpc !== 'undefined' && typeof rpc.getSessionID === 'function') {
		var rsid = rpc.getSessionID();
		if (rsid && !/^0+$/.test(rsid)) return rsid;
	}
	return '';
}

function apiFetch(path, opts) {
	var hdrs = Object.assign({ 'Content-Type': 'application/json' }, (opts && opts.headers) || {});
	var tok = getSessionToken();
	if (tok) hdrs['X-LuCI-Session'] = tok;
	var cfg = Object.assign({}, opts || {}, { headers: hdrs });
	delete cfg.timeout;
	var method = (cfg.method || 'GET').toUpperCase();
	var timeoutMs = (opts && opts.timeout) ? opts.timeout : (method === 'GET' ? 3000 : 15000);
	if (!cfg.signal && typeof AbortSignal !== 'undefined' && AbortSignal.timeout) {
		cfg.signal = AbortSignal.timeout(timeoutMs);
	}
	return fetch(API + path, cfg).then(function(r) {
		if (r.status === 401) {
			var err = new Error('OpenWrt authentication required');
			err.authRequired = true;
			throw err;
		}
		return r.text().then(function(txt) {
			var data = {};
			if (txt) {
				try { data = JSON.parse(txt); } catch (e) { data = { error: txt }; }
			}
			if (!r.ok && !data.error) data.error = 'HTTP ' + r.status;
			if (!r.ok) data._httpStatus = r.status;
			return data;
		});
	});
}

var _npRefreshFn = null;
var _npLiveRefreshFn = null;
var _npActiveTab = 'users';
var _npAutoRefreshTimer = null;

function npTableWrap(tbl) {
	return E('div', { 'style': 'width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch' }, tbl);
}

function fmtSpeed(kbps) {
	var n = Number(kbps || 0);
	if (n <= 0) return _('Unlimited');
	if (n >= 1000) return (n / 1000).toFixed(1) + ' Mbps';
	return n + ' Kbps';
}

function fmtQuota(mb) {
	var n = Number(mb || 0);
	if (n <= 0) return _('Unlimited');
	if (n >= 1024) return (n / 1024).toFixed(2) + ' GB';
	return n.toFixed(n % 1 === 0 ? 0 : 1) + ' MB';
}

function fmtExpiry(isoStr) {
	if (!isoStr) return _('Unlimited');
	var d = new Date(isoStr);
	if (isNaN(d.getTime())) return isoStr;
	var diff = d.getTime() - Date.now();
	var pad = function(x) { return String(x).padStart(2, '0'); };
	var local = d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
	if (diff <= 0) return local + ' (' + _('Expired') + ')';
	var mins = Math.floor(diff / 60000);
	var days = Math.floor(mins / 1440);
	var hrs = Math.floor((mins % 1440) / 60);
	if (days > 0) return local + ' (' + days + 'd ' + hrs + 'h)';
	if (hrs > 0) return local + ' (' + hrs + 'h ' + (mins % 60) + 'm)';
	return local + ' (' + mins + 'm)';
}

function npBadge(text, kind) {
	var cls = 'label';
	var extra = 'margin:0 4px 2px 0;display:inline-block;';
	if (kind === 'success') cls = 'label success';
	else if (kind === 'warning') cls = 'label warning';
	else if (kind === 'notice' || kind === 'primary') cls = 'label notice';
	else if (kind === 'error') {
		cls = 'label';
		extra += 'background:var(--error-color-high,#d00000);color:var(--on-error-color,#fff);';
	} else {
		extra += 'background:var(--background-color-low);color:var(--text-color-medium);border:1px solid var(--border-color-medium);';
	}
	return E('span', { 'class': cls, 'style': extra }, text);
}

function npIfacePolicyBadge(label, isOpen, lanZone, wanZone) {
	var z = isOpen ? lanZone : wanZone;
	var style = (z && typeof firewall.getZoneColorStyle === 'function')
		? firewall.getZoneColorStyle(z)
		: (isOpen ? '--zone-color-rgb:144,240,144;' : '--zone-color-rgb:240,144,144;');
	style += 'display:inline-flex;align-items:center;padding:2px 8px;margin:0 4px 2px 0;font-size:12px;vertical-align:middle;';
	return E('span', {
		'class': 'zonebadge',
		'style': style
	}, [
		E('strong', {}, label + ': ' + (isOpen ? _('Open') : _('Blocked')))
	]);
}

function npProgressBar(usedMB, limitMB) {
	var lim = Number(limitMB || 0);
	if (lim <= 0) return '';
	var pct = Math.min(100, Math.max(0, (Number(usedMB || 0) / lim) * 100));
	var color = pct >= 95 ? 'var(--error-color-high,#d00000)' : (pct >= 75 ? 'var(--warn-color-high,#efbd0b)' : 'var(--primary-color-high,#1976d2)');
	return E('div', { 'style': 'width:100%;max-width:160px;height:6px;background:var(--background-color-low,#e5e7eb);border:1px solid var(--border-color-medium,#ccc);border-radius:3px;overflow:hidden;margin-top:3px' }, [
		E('div', { 'style': 'height:100%;width:' + pct.toFixed(1) + '%;background:' + color })
	]);
}

function confirmModal(title, msg, onConfirm) {
	ui.showModal(title, [
		E('p', {}, msg),
		E('div', { 'class': 'right', 'style': 'margin-top:12px;display:flex;justify-content:flex-end;gap:8px' }, [
			E('button', { 'class': 'cbi-button cbi-button-reset', 'click': ui.hideModal }, _('Cancel')),
			E('button', {
				'class': 'cbi-button cbi-button-remove',
				'click': function() {
					ui.hideModal();
					onConfirm();
				}
			}, _('Confirm'))
		])
	]);
}

function bindHint(inputEl, fn) {
	var hint = E('span', { 'style': 'margin-left:8px;font-size:12px;opacity:0.75' }, fn(inputEl.value));
	inputEl.addEventListener('input', function() { hint.textContent = fn(inputEl.value); });
	return E('span', { 'style': 'display:inline-flex;align-items:center;flex-wrap:wrap' }, [inputEl, hint]);
}

function npNotify(msg, kind, timeoutMs) {
	var body = E('p', msg);
	var cls = kind || 'info';
	var ms = (typeof timeoutMs === 'number' && timeoutMs > 0)
		? timeoutMs
		: ((cls === 'error' || cls === 'danger' || cls === 'warning') ? 8000 : 4000);
	if (typeof ui.addTimeLimitedNotification === 'function') {
		return ui.addTimeLimitedNotification(null, body, ms, cls);
	}
	var el = ui.addNotification(null, body, cls);
	if (el) {
		window.setTimeout(function() {
			if (el.parentNode) el.parentNode.removeChild(el);
		}, ms);
	}
	return el;
}

function friendlyFetchError(err) {
	var msg = (err && err.message) ? String(err.message) : '';
	var activePort = (window.location.protocol === 'https:') ? _npTlsPort : _npHttpPort;
	if (!msg || /failed to fetch|networkerror|load failed/i.test(msg)) {
		return _('Cannot reach NetPilot API (') + API + _('). Ensure TCP port ') + activePort + _(' is allowed in OpenWrt Firewall for this interface, or open LuCI from LAN.');
	}
	return msg;
}

function runAction(btn, reqPromise, opts) {
	opts = opts || {};
	if (btn) btn.disabled = true;
	return Promise.resolve(reqPromise).then(function(res) {
		if (res && res.error) {
			if (btn) btn.disabled = false;
			npNotify(res.error, 'error');
			return res;
		}
		if (opts.onSuccess) opts.onSuccess(res);
		if (opts.notify) npNotify(typeof opts.notify === 'function' ? opts.notify(res) : opts.notify, opts.notifyKind || 'success', opts.notifyTimeout);
		if (opts.reload) {
			if (typeof _npRefreshFn === 'function') {
				return _npRefreshFn().then(function() {
					if (btn) btn.disabled = false;
					return res;
				}).catch(function() {
					window.location.reload();
					return res;
				});
			}
			window.location.reload();
		} else if (btn) {
			btn.disabled = false;
		}
		return res;
	}).catch(function(err) {
		if (btn) btn.disabled = false;
		if (err && err.authRequired) {
			npNotify(_('Session expired. Reloading to re-authenticate...'), 'warning', 5000);
			if (typeof _npRefreshFn === 'function') { _npRefreshFn(); return; }
			window.location.reload();
			return;
		}
		npNotify(friendlyFetchError(err), 'error');
	});
}

function pkgLink(pkg, pkgPath) {
	return E('a', {
		'href': L.url(pkgPath || 'admin/system/package-manager') + '?query=' + encodeURIComponent(pkg)
	}, pkg);
}

function cbiRow(label, desc, fieldEl) {
	var descChildren = Array.isArray(desc) ? desc : (desc ? [desc] : []);
	return E('div', { 'class': 'cbi-value' }, [
		E('label', { 'class': 'cbi-value-title' }, label),
		E('div', { 'class': 'cbi-value-field' }, [
			fieldEl,
			descChildren.length ? E('div', { 'class': 'cbi-value-description' }, descChildren) : ''
		])
	]);
}

return view.extend({
	load: function() {
		try { uci.unload('netpilot'); } catch (e) {}
		return uci.load('netpilot').catch(function() { return null; }).then(function(uciLoaded) {
			var listenAddr = uci.get('netpilot', 'main', 'listen') || ':8085';
			var tlsListenAddr = uci.get('netpilot', 'main', 'tls_listen') || ':8443';
			configureEndpoints(listenAddr, tlsListenAddr);

			var luciCalls = Promise.all([
				network.getDevices().catch(function() { return []; }),
				network.getNetworks().catch(function() { return []; }),
				firewall.getZones().catch(function() { return []; }),
				callRcList('netpilot').catch(function() { return {}; })
			]);

			var legacyApi = function() {
				return Promise.all([
					apiFetch('/users').catch(function() { return []; }),
					apiFetch('/guest').catch(function() { return {}; }),
					apiFetch('/sessions').catch(function() { return []; }),
					apiFetch('/wizard').catch(function() { return { dependencies: [] }; }),
					apiFetch('/interfaces').catch(function() { return { available: ['br-lan'], selected: ['br-lan'] }; }),
					apiFetch('/certs').catch(function() { return { present: false }; }),
					apiFetch('/time').catch(function() { return {}; }),
					apiFetch('/theme').catch(function() { return { custom: false }; }),
					apiFetch('/config').catch(function(e) {
						if (e && e.authRequired) return { _authRequired: true };
						return { enabled: false, mode: 'quota_only', listen: listenAddr, tls_listen: tlsListenAddr, radius_secret: '' };
					}),
					apiFetch('/global').catch(function() { return { enabled: true, download_kbps: 4096, upload_kbps: 2048, traffic_limit_mb: 2000, period: 'day' }; }),
					apiFetch('/devices').catch(function() { return []; }),
					apiFetch('/health').then(function() { return true; }).catch(function() { return false; }),
					apiFetch('/portal-settings').catch(function() { return {}; }),
					apiFetch('/walled-garden').catch(function() { return []; }),
					apiFetch('/profiles').catch(function() { return []; }),
					apiFetch('/vouchers').catch(function() { return []; }),
					apiFetch('/zones').catch(function() { return []; })
				]).then(function(r) {
					return {
						users: r[0], guest: r[1], sessions: r[2], wizard: r[3],
						interfaces: r[4], certs: r[5], time: r[6], theme: r[7],
						config: r[8], global: r[9], devices: r[10], healthOk: r[11],
						portal_settings: r[12], walled_garden: r[13], profiles: r[14],
						vouchers: r[15], zones: r[16]
					};
				});
			};

			var bootReq = apiFetch('/bootstrap', { timeout: 6000 }).then(function(res) {
				if (res && res._httpStatus === 404) return legacyApi();
				if (res && res.error) return legacyApi();
				res.healthOk = true;
				return res;
			}).catch(function(e) {
				if (e && e.authRequired) {
					return {
						config: { _authRequired: true },
						healthOk: false
					};
				}
				return legacyApi();
			});

			return Promise.all([bootReq, luciCalls]).then(function(pair) {
				var b = pair[0] || {};
				var lc = pair[1] || [];
				return [
					b.users || [],
					b.guest || {},
					b.sessions || [],
					b.wizard || { dependencies: [] },
					b.interfaces || { available: ['br-lan'], selected: ['br-lan'] },
					b.certs || { present: false },
					b.time || {},
					b.theme || { custom: false },
					b.config || { enabled: false, mode: 'quota_only', listen: listenAddr, tls_listen: tlsListenAddr, radius_secret: '' },
					b.global || { enabled: true, download_kbps: 4096, upload_kbps: 2048, traffic_limit_mb: 2000, period: 'day' },
					b.devices || [],
					lc[0] || [],
					lc[1] || [],
					lc[2] || [],
					!!b.healthOk,
					uciLoaded,
					lc[3] || {},
					b.portal_settings || {},
					b.walled_garden || [],
					b.profiles || [],
					b.vouchers || [],
					b.zones || []
				];
			});
		});
	},

	render: function(data) {
		var viewSelf = this;
		function refreshView() {
			return Promise.resolve(viewSelf.load()).then(function(nextData) {
				return viewSelf.render(nextData);
			}).then(function(nextNode) {
				var cur = document.getElementById('netpilot_view_root');
				if (cur && cur.parentNode && nextNode) {
					cur.parentNode.replaceChild(nextNode, cur);
				} else {
					window.location.reload();
				}
			});
		}
		_npRefreshFn = refreshView;
		var users = data[0] || [];
		var guest = data[1] || {};
		var sessions = data[2] || [];
		var wizard = data[3] || { dependencies: [] };
		var ifaces = data[4] || { available: ['br-lan'], selected: ['br-lan'] };
		var certStatus = data[5] || { present: false };
		var sysTime = data[6] || {};
		var themeStatus = data[7] || { custom: false };
		var uciConfig = data[8] || { enabled: false, mode: 'quota_only', listen: _npListenAddr, tls_listen: _npTlsListenAddr, radius_secret: '' };
		if (uciConfig.listen || uciConfig.tls_listen) {
			configureEndpoints(uciConfig.listen || _npListenAddr, uciConfig.tls_listen || _npTlsListenAddr);
		}
		var healthOk = !!data[14];
		var rcStatus = data[16] || {};
		var svcInfo = rcStatus.netpilot || null;
		var uciEnabledVal = uci.get('netpilot', 'main', 'enabled');
		var serviceRunning = healthOk || !!(svcInfo && svcInfo.running);
		if (!serviceRunning && !uciConfig._authRequired) {
			var defMode = uci.get('netpilot', 'main', 'mode') || 'quota_only';
			var startBtn = E('button', {
				'class': 'cbi-button cbi-button-apply',
				'click': function(ev) {
					var btn = ev.currentTarget;
					btn.disabled = true;
					btn.textContent = _('Enabling & Starting...');
					callUciSet('netpilot', 'main', { 'enabled': '1' })
						.then(function() { return callUciCommit('netpilot'); })
						.catch(function() { return null; })
						.then(function() { return callRcInit('netpilot', 'enable'); })
						.catch(function() { return null; })
						.then(function() { return callRcInit('netpilot', 'start'); })
						.catch(function() { return null; })
						.then(function() {
							var tries = 0;
							function waitHealth() {
								apiFetch('/health').then(function() {
									refreshView();
								}).catch(function() {
									tries++;
									if (tries < 12) window.setTimeout(waitHealth, 400);
									else refreshView();
								});
							}
							window.setTimeout(waitHealth, 500);
						});
				}
			}, _('Enable & Start NetPilot Service'));
			return E('div', { 'id': 'netpilot_view_root', 'class': 'cbi-map' }, [
				E('h2', { 'name': 'content' }, _('NetPilot — Service Disabled')),
				E('div', { 'class': 'cbi-map-descr' }, _('NetPilot is disabled by default after installation and requires manual activation before enforcing traffic rules or captive portal.')),
				E('div', { 'class': 'cbi-section' }, [
					E('div', { 'class': 'alert-message warning' }, [
						E('strong', {}, _('Service Status: Stopped / Disabled')),
						uciEnabledVal === '0' ? _(' (netpilot.main.enabled = 0)') : ''
					]),
					cbiRow(_('Preconfigured Mode'), _('Mode A (Quota & Speed Only) ships with a ready default rule (4096 Kbps Down / 2048 Kbps Up / 2000 MB Daily) applied once activated.'), E('span', {}, defMode)),
					cbiRow(_('Manual CLI Alternative'), _('Or enable from OpenWrt SSH shell:'), E('code', {}, "uci set netpilot.main.enabled='1' && uci commit netpilot && /etc/init.d/netpilot enable && /etc/init.d/netpilot start")),
					E('div', { 'class': 'cbi-page-actions' }, [startBtn])
				])
			]);
		}
		if (uciConfig._authRequired) {
			var aUser = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': 'root' });
			var aPass = E('input', { 'type': 'password', 'class': 'cbi-input-text', 'placeholder': _('OpenWrt root password (leave blank if unset)') });
			var aMsg = E('div', { 'style': 'color:var(--error-color-high,#d00000);margin-top:6px' });
			var loginBtn = E('button', {
				'class': 'cbi-button cbi-button-apply',
				'click': function() {
					aMsg.textContent = '';
					fetch(API + '/auth/login', {
						method: 'POST',
						headers: { 'Content-Type': 'application/json' },
						body: JSON.stringify({ username: aUser.value || 'root', password: aPass.value || '' })
					}).then(function(r) { return r.json().then(function(j) { return { status: r.status, body: j }; }); })
					.then(function(res) {
						if (res.status === 200 && res.body && res.body.token) {
							try { window.sessionStorage.setItem('netpilot_session', res.body.token); } catch (e) {}
							refreshView();
						} else {
							aMsg.textContent = (res.body && res.body.error) || _('Invalid OpenWrt credentials.');
						}
					}).catch(function(err) {
						aMsg.textContent = err.message || _('Connection error');
					});
				}
			}, _('Log in'));
			return E('div', { 'id': 'netpilot_view_root', 'class': 'cbi-map' }, [
				E('h2', { 'name': 'content' }, _('NetPilot — Authorization Required')),
				E('div', { 'class': 'cbi-map-descr' }, _('Please enter your OpenWrt system credentials (default user: root) to manage NetPilot.')),
				E('div', { 'class': 'cbi-section' }, [
					cbiRow(_('Username'), '', aUser),
					cbiRow(_('Password'), '', aPass),
					aMsg,
					E('div', { 'class': 'cbi-page-actions' }, [loginBtn])
				])
			]);
		}
		var globalCfg = data[9] || { enabled: true, download_kbps: 4096, upload_kbps: 2048, traffic_limit_mb: 2000, period: 'day' };
		var deviceList = data[10] || [];
		var netDevices = data[11] || [];
		var netInterfaces = data[12] || [];
		var fwZones = data[13] || [];
		var portalSettings = data[17] || {};
		var walledGarden = data[18] || [];
		var profiles = data[19] || [];
		var vouchers = data[20] || [];
		var zones = data[21] || [];
		var isQuotaOnly = (uciConfig.mode === 'quota_only');
		var isHybrid = (uciConfig.mode === 'hybrid');
		var pendingUsers = users.filter(function(u) { return !!u.pending_approval; });
		var onlineDevicesCount = deviceList.filter(function(d) { return d.online && d.policy !== 'unmanaged'; }).length;
		var totalBytes = 0;
		deviceList.forEach(function(d) { if (d.policy !== 'unmanaged') totalBytes += Number(d.bytes_used || 0); });
		users.forEach(function(u) { totalBytes += Number(u.traffic_used_mb || 0) * 1024 * 1024; });
		var missingTc = (wizard.dependencies || []).some(function(d) { return d.name === 'tc-tiny' && !d.installed; });
		var activeConflicts = (wizard.conflicts || []).filter(function(c) { return !!c.active; });
		var pkgPath = (wizard.openwrt_major === '22' || wizard.openwrt_major === '23')
			? 'admin/system/opkg'
			: 'admin/system/package-manager';
		var acmePkg = wizard.openwrt_major === '22' ? 'acme' : 'acme-acmesh';
		var acmeDnsPkg = wizard.openwrt_major === '22' ? 'acme-dnsapi' : 'acme-acmesh-dnsapi';

		var pageDesc = isQuotaOnly
			? _('Manage LAN/WLAN devices, global or per-device speed and quota limits, local traffic policy, and outgoing VPN routing.')
			: (isHybrid
				? _('Manage captive portal accounts, vouchers, active sessions, and a device whitelist for clients that should bypass login.')
				: _('Manage captive portal accounts, vouchers, active sessions, branding, and outgoing VPN routing.'));

		var root = E('div', { 'id': 'netpilot_view_root', 'class': 'cbi-map' }, [
			E('h2', { 'name': 'content' }, _('NetPilot')),
			E('div', { 'class': 'cbi-map-descr' }, pageDesc)
		]);
		if (svcInfo && svcInfo.running && !healthOk) {
			var warnChildren = [
				E('strong', {}, _('NetPilot API unreachable (showing fallback defaults): ')),
				API + '. '
			];
			if (window.location.protocol === 'https:') {
				warnChildren.push(_('Ensure a TLS certificate is installed for port ') + _npTlsPort + _(' (or open LuCI over HTTP to reach port ') + _npHttpPort + _('). '));
			} else {
				warnChildren.push(_('TCP port ') + _npHttpPort + _(' is blocked or refused on this interface (e.g. WAN). Open it in '));
				warnChildren.push(E('a', { 'href': L.url('admin/network/firewall/rules') }, _('Firewall Traffic Rules')));
				warnChildren.push(_(' or open LuCI from LAN (br-lan). Changes will fail until reachable.'));
			}
			root.appendChild(E('div', { 'class': 'alert-message warning' }, warnChildren));
		}
		if (activeConflicts.length > 0) {
			var conflictSummary = activeConflicts.map(function(c) {
				return c.service + (c.detail ? ' (' + c.detail + ')' : '');
			}).join(', ');
			root.appendChild(E('div', {
				'class': 'alert-message error',
				'style': 'border-left:4px solid var(--error-color-high,#d00000)'
			}, [
				E('strong', {}, _('Conflict Warning: ')),
				_('Active service(s) may conflict with NetPilot operation: ') + conflictSummary + '. ',
				_('SQM (luci-app-sqm / sqm-scripts) and UPnP (luci-app-upnp / miniupnpd-nftables) can interfere with speed shaping, captive portal isolation, or VPN routing. See the NetPilot README for details.')
			]));
		}

		// Overview KPI Summary Bar
		var modeLabel = isQuotaOnly ? _('Mode A: Devices & Quotas') : (isHybrid ? _('Hybrid: Portal + Whitelist') : _('Mode B: Captive Portal'));
		var alertItems = [];
		if (activeConflicts.length) alertItems.push(activeConflicts.map(function(c) { return c.service + ' conflict'; }).join(', '));
		if (missingTc) alertItems.push('tc-tiny missing');
		if (!certStatus.present) alertItems.push('HTTP only (no TLS)');
		if (pendingUsers.length) alertItems.push(pendingUsers.length + ' pending');
		function kpiCard(title, val, sub, accent, liveRole) {
			var valEl = E('div', { 'style': 'font-size:18px;font-weight:700;color:var(--text-color-highest);margin:2px 0' }, val);
			var subEl = E('div', { 'style': 'font-size:12px;color:var(--text-color-medium)' }, sub);
			var cardEl = E('div', {
				'role': liveRole ? 'status' : null,
				'aria-atomic': liveRole ? 'true' : null,
				'style': 'flex:1;min-width:155px;padding:10px 14px;border:1px solid var(--border-color-high,#ccc);border-left:3px solid ' + accent + ';border-radius:3px;background:var(--background-color-medium,transparent)'
			}, [
				E('div', { 'style': 'font-size:12px;color:var(--text-color-medium);font-weight:600' }, title),
				valEl,
				subEl
			]);
			return { el: cardEl, valEl: valEl, subEl: subEl };
		}
		var kpiOnline = kpiCard(isQuotaOnly ? _('Online Devices') : _('Sessions / Users'), isQuotaOnly ? String(onlineDevicesCount) : (sessions.length + ' / ' + users.length), isQuotaOnly ? _('active LAN devices') : _('active sessions / users'), 'var(--primary-color-high,#1976d2)', false);
		var kpiTraffic = kpiCard(_('Total Traffic'), fmtQuota(totalBytes / (1024 * 1024)), _('tracked usage'), 'var(--primary-color-medium,#1564c0)', false);
		var kpiAlerts = kpiCard(_('Alerts'), alertItems.length ? String(alertItems.length) : _('OK'), alertItems.length ? alertItems.join(', ') : _('All systems nominal'), activeConflicts.length ? 'var(--error-color-high,#d00000)' : (alertItems.length ? 'var(--warn-color-high,#efbd0b)' : 'var(--success-color-high,#00ac59)'), true);
		var kpiService = kpiCard(_('Service & Mode'), serviceRunning ? _('Running') : _('Stopped'), modeLabel, serviceRunning ? 'var(--success-color-high,#00ac59)' : 'var(--error-color-high,#d00000)', false);

		var liveRefs = {
			sessBody: null,
			sessCountEl: null,
			usersCountEl: null,
			devUsageById: {},
			userUsageById: {},
			tabUsersLink: null
		};

		function updateLiveKPIs() {
			var pUsers = users.filter(function(u) { return !!u.pending_approval; });
			var onCnt = deviceList.filter(function(d) { return d.online && d.policy !== 'unmanaged'; }).length;
			var tBytes = 0;
			deviceList.forEach(function(d) { if (d.policy !== 'unmanaged') tBytes += Number(d.bytes_used || 0); });
			users.forEach(function(u) { tBytes += Number(u.traffic_used_mb || 0) * 1024 * 1024; });
			var al = [];
			if (activeConflicts.length) al.push(activeConflicts.map(function(c) { return c.service + ' conflict'; }).join(', '));
			if (missingTc) al.push('tc-tiny missing');
			if (!certStatus.present) al.push('HTTP only (no TLS)');
			if (pUsers.length) al.push(pUsers.length + ' pending');
			kpiOnline.valEl.textContent = isQuotaOnly ? String(onCnt) : (sessions.length + ' / ' + users.length);
			kpiTraffic.valEl.textContent = fmtQuota(tBytes / (1024 * 1024));
			kpiAlerts.valEl.textContent = al.length ? String(al.length) : _('OK');
			kpiAlerts.subEl.textContent = al.length ? al.join(', ') : _('All systems nominal');
			kpiAlerts.el.style.borderLeftColor = activeConflicts.length ? 'var(--error-color-high,#d00000)' : (al.length ? 'var(--warn-color-high,#efbd0b)' : 'var(--success-color-high,#00ac59)');
			if (liveRefs.tabUsersLink) {
				var psfx = pUsers.length ? (' (' + pUsers.length + ' ' + _('pending') + ')') : '';
				liveRefs.tabUsersLink.textContent = (isQuotaOnly ? _('Devices & Quotas') : (isHybrid ? _('Users & Whitelist') : _('Users & Vouchers'))) + psfx;
			}
		}

		function refreshLive() {
			if (typeof document !== 'undefined' && document.hidden) return Promise.resolve();
			if (typeof document !== 'undefined' && !document.getElementById('netpilot_view_root')) {
				if (_npAutoRefreshTimer) { window.clearInterval(_npAutoRefreshTimer); _npAutoRefreshTimer = null; }
				return Promise.resolve();
			}
			var ae = (typeof document !== 'undefined') ? document.activeElement : null;
			if (ae && (ae.tagName === 'INPUT' || ae.tagName === 'TEXTAREA' || ae.tagName === 'SELECT')) return Promise.resolve();
			if (typeof document !== 'undefined' && document.querySelector) {
				if (document.querySelector('.cbi-dropdown[open]') || document.querySelector('.modal-overlay-active')) return Promise.resolve();
			}
			return apiFetch('/live', { timeout: 4000 }).then(function(res) {
				if (!res || res.error || res._httpStatus) return;
				if (Array.isArray(res.users)) users = res.users;
				if (Array.isArray(res.sessions)) sessions = res.sessions;
				if (Array.isArray(res.devices)) deviceList = res.devices;
				if (res.global) globalCfg = res.global;
				updateLiveKPIs();
				// Update existing device & user usage/status nodes in-place (preserves scroll, filters & dropdowns)
				deviceList.forEach(function(d) {
					var slot = liveRefs.devUsageById[d.id];
					if (!slot) return;
					var usedMB = (d.bytes_used || 0) / (1024 * 1024);
					var effLim = d.policy === 'exempt' ? 0
						: (d.policy === 'custom' ? Number(d.traffic_limit_mb || 0)
						: (globalCfg.enabled ? Number(globalCfg.traffic_limit_mb || 0) : 0));
					var effTxt = effLim > 0 ? fmtQuota(effLim) + ' (' + ((d.policy === 'custom' ? d.period : globalCfg.period) || 'day') + ')' : '∞';
					if (slot.usageEl) slot.usageEl.textContent = fmtQuota(usedMB) + ' / ' + effTxt;
					if (slot.barWrap) {
						while (slot.barWrap.firstChild) slot.barWrap.removeChild(slot.barWrap.firstChild);
						var nb = npProgressBar(usedMB, effLim);
						if (nb) slot.barWrap.appendChild(nb);
					}
					if (slot.statusEl) {
						slot.statusEl.className = d.online ? 'label success' : 'label';
						slot.statusEl.textContent = d.online ? _('Online') : _('Offline');
					}
				});
				users.forEach(function(u) {
					var uslot = liveRefs.userUsageById[u.id];
					if (!uslot) return;
					if (uslot.usageEl) uslot.usageEl.textContent = fmtQuota(u.traffic_used_mb) + ' / ' + fmtQuota(u.traffic_limit_mb);
					if (uslot.barWrap) {
						while (uslot.barWrap.firstChild) uslot.barWrap.removeChild(uslot.barWrap.firstChild);
						var ub = npProgressBar(u.traffic_used_mb, u.traffic_limit_mb);
						if (ub) uslot.barWrap.appendChild(ub);
					}
				});
				if (liveRefs.sessCountEl) liveRefs.sessCountEl.textContent = _('Active Sessions') + ' (' + sessions.length + ')';
				if (liveRefs.renderSessRows) liveRefs.renderSessRows();
			}).catch(function() {});
		}
		_npLiveRefreshFn = refreshLive;

		var autoRefWrap = E('label', { 'style': 'display:inline-flex;align-items:center;gap:6px;font-size:12px;cursor:pointer;margin:4px 0 10px 0' });
		var autoRefChk = E('input', { 'type': 'checkbox' });
		try { autoRefChk.checked = window.sessionStorage.getItem('np_autorefresh') === '1'; } catch (e) {}
		if (_npAutoRefreshTimer) { window.clearInterval(_npAutoRefreshTimer); _npAutoRefreshTimer = null; }
		function syncAutoRefresh() {
			if (_npAutoRefreshTimer) { window.clearInterval(_npAutoRefreshTimer); _npAutoRefreshTimer = null; }
			if (autoRefChk.checked) {
				_npAutoRefreshTimer = window.setInterval(function() {
					refreshLive();
				}, 10000);
			}
		}
		autoRefChk.addEventListener('change', function() {
			try { window.sessionStorage.setItem('np_autorefresh', autoRefChk.checked ? '1' : '0'); } catch (e) {}
			syncAutoRefresh();
		});
		syncAutoRefresh();
		autoRefWrap.appendChild(autoRefChk);
		autoRefWrap.appendChild(document.createTextNode(_('Auto-refresh live stats every 10s (pauses in background or while editing)')));

		root.appendChild(E('div', { 'style': 'display:flex;gap:10px;flex-wrap:wrap;margin:10px 0 6px 0' }, [
			kpiService.el, kpiOnline.el, kpiTraffic.el, kpiAlerts.el
		]));
		root.appendChild(autoRefWrap);

		// Native LuCI Tab Menu (lazy tab rendering — hidden tabs construct DOM on first click)
		var pendingSuffix = pendingUsers.length ? (' (' + pendingUsers.length + ' ' + _('pending') + ')') : '';
		var tabs = [
			{ id: 'users', title: (isQuotaOnly ? _('Devices & Quotas') : (isHybrid ? _('Users & Whitelist') : _('Users & Vouchers'))) + pendingSuffix },
			{ id: 'guest', title: isQuotaOnly ? _('Portal Theme') : _('Portal & Branding') },
			{ id: 'access', title: _('Rules & Plans') },
			{ id: 'certs', title: _('SSL Certificates') },
			{ id: 'network', title: _('Settings') }
		];
		var tabBar = E('ul', { 'class': 'cbi-tabmenu' });
		var tabPanes = {};
		var tabBuilders = {};
		var tabBuilt = {};

		function ensureTabBuilt(id) {
			if (tabBuilt[id] || !tabBuilders[id] || !tabPanes[id]) return;
			tabBuilt[id] = true;
			tabBuilders[id]();
		}

		function switchTab(activeId) {
			if (!tabPanes[activeId]) activeId = 'users';
			_npActiveTab = activeId;
			ensureTabBuilt(activeId);
			Array.from(tabBar.children).forEach(function(li) {
				var isAct = li.getAttribute('data-tab') === activeId;
				li.className = isAct ? 'cbi-tab' : 'cbi-tab-disabled';
			});
			Object.keys(tabPanes).forEach(function(id) {
				tabPanes[id].style.display = (id === activeId) ? '' : 'none';
			});
		}

		tabs.forEach(function(t) {
			var isAct = (t.id === _npActiveTab) || (!_npActiveTab && t.id === 'users');
			var linkEl = E('a', {
				'href': '#',
				'click': function(ev) {
					ev.preventDefault();
					switchTab(t.id);
				}
			}, t.title);
			if (t.id === 'users') liveRefs.tabUsersLink = linkEl;
			var li = E('li', {
				'class': isAct ? 'cbi-tab' : 'cbi-tab-disabled',
				'data-tab': t.id
			}, [linkEl]);
			tabBar.appendChild(li);
			tabPanes[t.id] = E('div', {
				'class': 'cbi-section',
				'style': isAct ? '' : 'display:none'
			});
		});
		if (!tabPanes[_npActiveTab]) _npActiveTab = 'users';
		root.appendChild(tabBar);
		tabs.forEach(function(t) { root.appendChild(tabPanes[t.id]); });

		function makeVpnPkgHints() {
			return [
				'WireGuard: ', pkgLink('kmod-wireguard', pkgPath),
				' · OpenVPN: ', pkgLink('openvpn-openssl', pkgPath),
				' · OpenConnect: ', pkgLink('openconnect', pkgPath)
			];
		}

		var iconExt = (wizard.openwrt_major === '22') ? '.png' : '.svg';
		var zoneByNetName = {};
		fwZones.forEach(function(z) {
			var zNets = (z && typeof z.getNetworks === 'function') ? z.getNetworks() : [];
			zNets.forEach(function(n) {
				if (n && !zoneByNetName[n]) zoneByNetName[n] = z;
			});
		});

		function resolveZoneForDevice(devObj, netNameHint) {
			if (devObj && typeof devObj.getNetworks === 'function') {
				var nets = devObj.getNetworks() || [];
				for (var i = 0; i < nets.length; i++) {
					var nName = nets[i] && nets[i].getName ? nets[i].getName() : '';
					if (nName && zoneByNetName[nName]) return zoneByNetName[nName];
				}
			}
			if (netNameHint && zoneByNetName[netNameHint]) return zoneByNetName[netNameHint];
			return null;
		}

		function normalizeIconType(rawType, name) {
			if (rawType === 'wireguard' || rawType === 'tunnel' || rawType === 'bridge' || rawType === 'wifi' || rawType === 'vlan' || rawType === 'alias' || rawType === 'ethernet') {
				return rawType;
			}
			if (/^wg/i.test(name || '')) return 'wireguard';
			if (/^(tun|tap|vpn-|oc|ppp)/i.test(name || '')) return 'tunnel';
			if (/^br-/i.test(name || '')) return 'bridge';
			if (/^(wlan|phy|wl)/i.test(name || '')) return 'wifi';
			if (name && name.indexOf('.') >= 0) return 'vlan';
			return 'ethernet';
		}

		function renderOpenWrtChoice(name, devObj, aliasNetObj, fallbackType, fallbackUp, absentLabel) {
			if (absentLabel) {
				return E([
					E('img', {
						'title': absentLabel,
						'src': L.resource('icons/ethernet_disabled' + iconExt)
					}),
					E('span', { 'class': 'hide-open' }, [name]),
					E('span', { 'class': 'hide-close' }, ['%s: "%s"'.format(absentLabel, name)])
				]);
			}
			var rawType = devObj && devObj.getType ? devObj.getType() : fallbackType;
			var type = normalizeIconType(rawType, name);
			var up = devObj && devObj.isUp ? devObj.isUp() : !!fallbackUp;
			var i18nLabel = (devObj && devObj.getI18n) ? devObj.getI18n() : name;
			if (devObj && devObj.getNetworks) {
				var nets = devObj.getNetworks() || [];
				if (nets.length > 0) {
					i18nLabel += ' (' + nets.map(function(n) { return n.getName(); }).join(', ') + ')';
				}
			}
			var iconEl = E('img', {
				'title': i18nLabel,
				'src': L.resource('icons/' + type + (up ? '' : '_disabled') + iconExt)
			});
			var openSpan = E('span', { 'class': 'hide-open' }, [name]);
			var closeSpan = E('span', { 'class': 'hide-close' }, [i18nLabel]);
			var z = resolveZoneForDevice(devObj, aliasNetObj && aliasNetObj.getName ? aliasNetObj.getName() : null);
			if (z && typeof firewall.getZoneColorStyle === 'function') {
				return E('span', {
					'class': 'zonebadge',
					'style': firewall.getZoneColorStyle(z)
				}, [iconEl, openSpan, closeSpan]);
			}
			return E([iconEl, openSpan, closeSpan]);
		}

		function buildOutgoingChoices(selectedVal) {
			var lanSet = { 'lo': true };
			(ifaces.selected || ['br-lan']).forEach(function(s) {
				if (s) lanSet[s] = true;
			});
			var choices = {};
			var order = [];
			var seen = {};

			netDevices.forEach(function(devObj) {
				var name = devObj && devObj.getName ? devObj.getName() : '';
				if (!name || (lanSet[name] && name !== selectedVal)) return;
				if (devObj.getType && devObj.getType() === 'alias') return;
				seen[name] = true;
				choices[name] = renderOpenWrtChoice(name, devObj, null, null, true);
				order.push(name);
			});

			netInterfaces.forEach(function(netObj) {
				var netName = netObj && netObj.getName ? netObj.getName() : '';
				if (!netName || netName === 'loopback' || netName === 'lan') return;
				var aliasDev = (typeof network.instantiateDevice === 'function')
					? network.instantiateDevice('@' + netName, netObj)
					: null;
				var aliasName = aliasDev && aliasDev.getName ? aliasDev.getName() : ('@' + netName);
				if (seen[aliasName]) return;
				seen[aliasName] = true;
				choices[aliasName] = renderOpenWrtChoice(aliasName, aliasDev, netObj, 'alias', netObj.isUp ? netObj.isUp() : false);
				order.push(aliasName);
			});

			(ifaces.outgoing_available || []).forEach(function(o) {
				if (!o || !o.name || seen[o.name] || (lanSet[o.name] && o.name !== selectedVal)) return;
				seen[o.name] = true;
				choices[o.name] = renderOpenWrtChoice(o.name, null, null, o.kind, o.up);
				order.push(o.name);
			});

			if (selectedVal && !seen[selectedVal]) {
				seen[selectedVal] = true;
				choices[selectedVal] = renderOpenWrtChoice(selectedVal, null, null, null, false, _('Absent Interface'));
				order.push(selectedVal);
			}

			return { choices: choices, order: order };
		}

		function makeOutgoingSelect(id, selectedVal, defaultLabel) {
			var built = buildOutgoingChoices(selectedVal);
			var choices = built.choices;
			var order = built.order;
			var createMarkup = '<li data-value="{{value}}">' +
				'<img title="' + _('Custom Interface') + ': &quot;{{value}}&quot;" src="' + L.resource('icons/ethernet_disabled' + iconExt) + '" />' +
				'<span class="hide-open">{{value}}</span>' +
				'<span class="hide-close">' + _('Custom Interface') + ': "{{value}}"</span>' +
				'</li>';
			var dd = new ui.Dropdown(selectedVal ? [selectedVal] : [], choices, {
				multiple: true,
				optional: true,
				sort: order,
				select_placeholder: E('em', defaultLabel || _('unspecified')),
				display_items: 1,
				dropdown_items: 8,
				create: true,
				create_markup: createMarkup
			});
			var curVal = selectedVal || '';
			var syncing = false;
			var wrap = E('div', {
				'id': id || null,
				'style': 'display:inline-block;max-width:100%'
			});
			Object.defineProperty(wrap, 'value', {
				get: function() { return curVal; },
				set: function(v) { setOutgoingSelectValue(wrap, v); }
			});
			Object.defineProperty(wrap, 'disabled', {
				get: function() { return wrap.hasAttribute('data-disabled'); },
				set: function(dis) {
					if (dis) wrap.setAttribute('data-disabled', '1');
					else wrap.removeAttribute('data-disabled');
					var btn = wrap.querySelector('.cbi-dropdown');
					if (btn) btn.style.pointerEvents = dis ? 'none' : '';
					if (btn) btn.style.opacity = dis ? '0.6' : '';
				}
			});
			wrap._dd = dd;
			wrap._choices = choices;
			wrap._setCur = function(v) { curVal = v || ''; };

			wrap._renderPromise = Promise.resolve(dd.render()).then(function(el) {
				el.addEventListener('cbi-dropdown-change', function() {
					if (syncing) return;
					var vals = dd.getValue();
					if (!Array.isArray(vals)) vals = vals ? [vals] : [];
					if (vals.length > 1) {
						var picked = '';
						for (var i = 0; i < vals.length; i++) {
							if (vals[i] !== curVal) { picked = vals[i]; break; }
						}
						if (!picked) picked = vals[vals.length - 1];
						curVal = picked;
						syncing = true;
						dd.setValue([picked]);
						syncing = false;
					} else if (vals.length === 1) {
						curVal = vals[0];
					} else {
						curVal = '';
					}
					wrap.dispatchEvent(new Event('change'));
				});
				wrap.appendChild(el);
				return el;
			});
			return wrap;
		}

		function setOutgoingSelectValue(sel, val) {
			var next = val || '';
			if (sel && sel._dd) {
				sel._setCur(next);
				Promise.resolve(sel._renderPromise).then(function(el) {
					if (next && sel._choices && !sel._choices[next]) {
						sel._choices[next] = renderOpenWrtChoice(next, null, null, null, false, _('Absent Interface'));
						if (typeof sel._dd.addChoices === 'function') {
							sel._dd.addChoices([next], sel._choices);
						} else if (el) {
							var ul = el.querySelector('ul.dropdown');
							if (ul && !ul.querySelector('li[data-value="' + next.replace(/"/g, '\\"') + '"]')) {
								var li = E('li', { 'data-value': next }, [sel._choices[next]]);
								ul.appendChild(li);
							}
						}
					}
					if (typeof sel._dd.setValue === 'function') {
						sel._dd.setValue(next ? [next] : []);
					}
				});
				return;
			}
			if (sel) sel.value = next;
		}

		if (pendingUsers.length > 0) {
			var pTbl = E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, _('Username')),
					E('th', { 'class': 'th' }, _('Client IP')),
					E('th', { 'class': 'th' }, _('Default Speed / Quota')),
					E('th', { 'class': 'th' }, _('Submitted')),
					E('th', { 'class': 'th' }, _('Actions'))
				])
			]);
			pendingUsers.forEach(function(pu) {
				pTbl.appendChild(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, E('strong', {}, pu.username)),
					E('td', { 'class': 'td' }, pu.ip || '-'),
					E('td', { 'class': 'td' }, pu.download_kbps + ' / ' + pu.upload_kbps + ' Kbps · ' + (pu.traffic_limit_mb || '∞') + ' MB'),
					E('td', { 'class': 'td' }, pu.created_at || '-'),
					E('td', { 'class': 'td' }, E('div', { 'style': 'display:flex;gap:6px;flex-wrap:wrap' }, [
						E('button', {
							'class': 'cbi-button cbi-button-apply',
							'click': function(ev) {
								runAction(ev.currentTarget, apiFetch('/users/' + pu.id + '/approve', { method: 'POST', body: '{}' }), { reload: true });
							}
						}, _('Approve')),
						E('button', {
							'class': 'cbi-button cbi-button-remove',
							'click': function(ev) {
								runAction(ev.currentTarget, apiFetch('/users/' + pu.id, { method: 'DELETE' }), { reload: true });
							}
						}, _('Reject'))
					]))
				]));
			});
			tabPanes.users.appendChild(E('h3', {}, _('Pending Registration Approvals') + ' (' + pendingUsers.length + ')'));
			tabPanes.users.appendChild(E('div', { 'class': 'cbi-section-descr' }, _('Self-registered accounts await OpenWrt administrator approval before access is granted.')));
			tabPanes.users.appendChild(pTbl);
		}

		// --- TAB 1 BUILDER (Lazy) ---
		tabBuilders.users = function() {
		if (isQuotaOnly) {
			// --- TAB 1 (Mode A: Quota & Speed Only, Captive Portal Disabled) ---
			var glEn = E('input', { 'id': 'gl_en', 'type': 'checkbox', 'checked': globalCfg.enabled ? 'checked' : null });
			var glPeriod = E('select', { 'id': 'gl_period', 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'hour', 'selected': globalCfg.period === 'hour' ? 'selected' : null }, _('Hourly (resets every hour)')),
				E('option', { 'value': 'day', 'selected': (!globalCfg.period || globalCfg.period === 'day') ? 'selected' : null }, _('Daily (resets at midnight)')),
				E('option', { 'value': 'week', 'selected': globalCfg.period === 'week' ? 'selected' : null }, _('Weekly (resets every 7 days)')),
				E('option', { 'value': 'year', 'selected': globalCfg.period === 'year' ? 'selected' : null }, _('Yearly (resets every year)')),
				E('option', { 'value': 'unlimited', 'selected': globalCfg.period === 'unlimited' ? 'selected' : null }, _('Unlimited (never auto-resets)'))
			]);
			var glDown = E('input', { 'id': 'gl_down', 'type': 'number', 'class': 'cbi-input-text', 'value': String(globalCfg.download_kbps || 0) });
			var glUp = E('input', { 'id': 'gl_up', 'type': 'number', 'class': 'cbi-input-text', 'value': String(globalCfg.upload_kbps || 0) });
			var glTraf = E('input', { 'id': 'gl_traf', 'type': 'number', 'class': 'cbi-input-text', 'value': String(globalCfg.traffic_limit_mb || 0) });
			var glOut = makeOutgoingSelect('gl_out', globalCfg.outgoing_iface || '', _('System Default Routing Table'));
			var glKS = E('input', { 'id': 'gl_ks', 'type': 'checkbox', 'checked': globalCfg.kill_switch ? 'checked' : null });
			var resetTxt = globalCfg.period_reset_at ? globalCfg.period_reset_at : _('Manual / Never');

			tabPanes.users.appendChild(E('h3', {}, _('Global Speed & Volume Limit (Captive Portal Disabled)')));
			tabPanes.users.appendChild(E('div', { 'class': 'cbi-section-node' }, [
				cbiRow(_('Enable Global Policy'), _('Automatically meter and shape every connected LAN/WLAN device without login unless exempted below.'), glEn),
				cbiRow(_('Quota Reset Period'), _('How often global device traffic counters reset automatically. Next reset: ') + resetTxt, glPeriod),
				cbiRow(_('Global Download Limit (Kbps)'), [
					_('Default download cap per device (0 = unlimited). Install '),
					pkgLink('tc-tiny', pkgPath),
					_(' and '),
					pkgLink('kmod-sched-core', pkgPath),
					'.'
				], glDown),
				cbiRow(_('Global Upload Limit (Kbps)'), _('Default upload cap per device (0 = unlimited).'), glUp),
				cbiRow(_('Global Quota Limit (MB)'), _('Maximum traffic per device per period (0 = unlimited). Over-quota devices have Internet & VPN blocked while local LAN/Samba/NFS remain open by default.'), bindHint(glTraf, function(v) { return '≈ ' + fmtQuota(v); })),
				cbiRow(_('Internal Traffic Policy'), _('Current over-quota behavior (Passwall TPROXY/REDIRECT & FakeIP 198.18.0.0/15 are always metered as Internet).'), E('div', { 'style': 'display:flex;gap:6px;flex-wrap:wrap;align-items:center' }, [
					npIfacePolicyBadge(_('LAN'), !portalSettings.block_lan_after_quota, zoneByNetName['lan'], zoneByNetName['wan']),
					npIfacePolicyBadge(_('Samba'), portalSettings.allow_samba_after_quota !== false, zoneByNetName['lan'], zoneByNetName['wan']),
					npIfacePolicyBadge(_('NFS'), portalSettings.allow_nfs_after_quota !== false, zoneByNetName['lan'], zoneByNetName['wan']),
					E('a', { 'class': 'cbi-button cbi-button-link', 'href': '#', 'style': 'font-size:12px', 'click': function(ev) { ev.preventDefault(); switchTab('access'); } }, _('Configure →'))
				])),
				cbiRow(_('Global Outgoing Interface'), [
					_('Optional default VPN/WAN route for connected devices. ')
				].concat(makeVpnPkgHints()), glOut),
				cbiRow(_('Global Kill Switch'), _('Block internet access if the global outgoing tunnel goes down.'), glKS),
				E('div', { 'class': 'cbi-page-actions' }, [
					E('button', {
						'class': 'cbi-button cbi-button-apply',
						'click': function(ev) {
							runAction(ev.currentTarget, apiFetch('/global', {
								method: 'PUT',
								body: JSON.stringify({
									enabled: glEn.checked,
									period: glPeriod.value,
									download_kbps: parseInt(glDown.value || '0', 10),
									upload_kbps: parseInt(glUp.value || '0', 10),
									traffic_limit_mb: parseInt(glTraf.value || '0', 10),
									outgoing_iface: glOut.value,
									kill_switch: glKS.checked
								})
							}), { reload: true });
						}
					}, _('Save Global Policy')),
					E('button', {
						'class': 'cbi-button cbi-button-reset',
						'style': 'margin-left:8px',
						'click': function(ev) {
							var b = ev.currentTarget;
							confirmModal(_('Reset Global Counters'), _('Reset traffic usage counters for all global-policy devices to 0?'), function() {
								runAction(b, apiFetch('/global/reset', { method: 'POST', body: '{}' }), { reload: true });
							});
						}
					}, _('Reset Global Counters Now'))
				])
			]));

			// Device Rule Form (Collapsed by default for simplicity; opens on "+ Add Device Manually" or row "Edit" / "Custom Limit")
			var editingDevId = null;
			var devFormHeading = E('h3', {}, _('Add / Edit Device Rule'));
			var dName = E('input', { 'id': 'd_name', 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'e.g. Living Room TV or Ali Phone' });
			var dSmart = E('input', { 'id': 'd_smart', 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'IP (192.168.1.50), MAC (AA:BB:..), or Hostname' });
			var dPolicy = E('select', { 'id': 'd_policy', 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'exempt' }, _('No Limit (Exempt from Global Speed & Quota)')),
				E('option', { 'value': 'unmanaged' }, _('Hide / Unmanage (Do Not Track or Limit)')),
				E('option', { 'value': 'custom' }, _('Custom Speed & Quota Limit')),
				E('option', { 'value': 'global' }, _('Use Global Default')),
				E('option', { 'value': 'blocked' }, _('Block Internet'))
			]);
			var dPeriod = E('select', { 'id': 'd_period', 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'hour' }, _('Hourly')),
				E('option', { 'value': 'day', 'selected': 'selected' }, _('Daily')),
				E('option', { 'value': 'week' }, _('Weekly')),
				E('option', { 'value': 'year' }, _('Yearly')),
				E('option', { 'value': 'unlimited' }, _('Unlimited'))
			]);
			var dDown = E('input', { 'id': 'd_down', 'type': 'number', 'class': 'cbi-input-text', 'value': '10240' });
			var dUp = E('input', { 'id': 'd_up', 'type': 'number', 'class': 'cbi-input-text', 'value': '5120' });
			var dTraf = E('input', { 'id': 'd_traf', 'type': 'number', 'class': 'cbi-input-text', 'value': '5000' });

			// Advanced device options (OpenWrt dnsmasq Static Lease / DUID + Outgoing VPN)
			var dMatch = E('select', { 'id': 'd_match', 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'auto' }, _('Auto (MAC + DUID/IAID + Static IP + Hostname) [Recommended]')),
				E('option', { 'value': 'duid' }, _('DUID / IAID only (survives Random MAC & IP change)')),
				E('option', { 'value': 'mac' }, _('MAC Address only')),
				E('option', { 'value': 'ip' }, _('Static IP only (survives Random MAC)')),
				E('option', { 'value': 'hostname' }, _('Hostname only (survives Random MAC + IP change)'))
			]);
			var dMac = E('input', { 'id': 'd_mac', 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'MAC (AA:BB:CC:DD:EE:FF)' });
			var dIp = E('input', { 'id': 'd_ip', 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'IPv4 (192.168.1.x)' });
			var dHost = E('input', { 'id': 'd_host', 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'Hostname (e.g. iPhone-Ali)' });
			var dDuid = E('input', { 'id': 'd_duid', 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'DUID/IAID hex (optional)' });
			var dLease = E('input', { 'id': 'd_lease', 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'Lease time (e.g. 12h, infinite)' });
			var dIpv6Tok = E('input', { 'id': 'd_ipv6tok', 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'IPv6 Token (e.g. ::2)' });
			var dSetTag = E('input', { 'id': 'd_settag', 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'Set Tag (optional)' });
			var dMatchTag = E('input', { 'id': 'd_matchtag', 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'Match Tag (optional)' });
			var dSyncDHCP = E('input', { 'id': 'd_syncdhcp', 'type': 'checkbox' });
			var dOut = makeOutgoingSelect('d_out', '', _('Follow Global Outgoing'));
			var dKS = E('input', { 'id': 'd_ks', 'type': 'checkbox' });

			var customPeriodRow = cbiRow(_('Reset Every & Speed (Down / Up Kbps)'), _('Applies only when Rule = Custom Speed & Quota Limit.'), E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap' }, [dPeriod, dDown, dUp]));
			var customQuotaRow = cbiRow(_('Data Quota (MB)'), _('Maximum MB per period (0 = unlimited).'), dTraf);
			var smartIdRow = cbiRow(_('Device IP, MAC, or Name'), _('Enter whichever one you know (IP, MAC address, or device hostname).'), dSmart);

			function syncSmartToAdvanced() {
				var v = (dSmart.value || '').trim();
				if (!v) return;
				if (/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(v)) {
					if (!dMac.value) dMac.value = v.toLowerCase();
				} else if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) {
					if (!dIp.value) dIp.value = v;
				} else {
					if (!dHost.value) dHost.value = v;
				}
			}

			function toggleCustomDevInputs() {
				var showCustom = (dPolicy.value === 'custom');
				customPeriodRow.style.display = showCustom ? '' : 'none';
				customQuotaRow.style.display = showCustom ? '' : 'none';
			}
			dPolicy.addEventListener('change', toggleCustomDevInputs);
			toggleCustomDevInputs();

			var advDevOpen = false;
			var advDevBox = E('div', { 'style': 'display:none;border-top:1px dashed var(--border-color-medium,#ccc);margin-top:8px;padding-top:8px' }, [
				cbiRow(_('Match Method'), _('How NetPilot keeps recognizing this device if it changes IP or randomizes MAC (OpenWrt DUID/IAID supported).'), dMatch),
				cbiRow(_('Hostname / MAC / IPv4'), _('OpenWrt DHCP Static Lease identifiers.'), E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap' }, [dHost, dMac, dIp])),
				cbiRow(_('DUID/IAIDs, Lease & IPv6'), _('Standard dnsmasq/odhcpd static lease fields for identifying randomized-MAC clients.'), E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap' }, [dDuid, dLease, dIpv6Tok])),
				cbiRow(_('DHCP Tags & Static Sync'), _('Optional dnsmasq tags and automatic registration into OpenWrt Static Leases (/etc/config/dhcp).'), E('div', { 'style': 'display:flex;align-items:center;gap:8px;flex-wrap:wrap' }, [
					dSetTag,
					dMatchTag,
					E('label', { 'style': 'display:inline-flex;align-items:center;gap:4px' }, [dSyncDHCP, _('Sync as OpenWrt DHCP Static Lease')])
				])),
				cbiRow(_('Outgoing VPN & Kill Switch'), _('Optional per-device VPN/WAN override.'), E('div', { 'style': 'display:flex;align-items:center;gap:10px;flex-wrap:wrap' }, [
					dOut,
					E('label', { 'style': 'display:inline-flex;align-items:center;gap:4px' }, [dKS, _('Kill Switch')])
				]))
			]);
			var advDevToggle = E('a', {
				'href': '#',
				'style': 'display:inline-block;margin:6px 0 8px 0;font-size:13px',
				'click': function(ev) {
					ev.preventDefault();
					advDevOpen = !advDevOpen;
					advDevBox.style.display = advDevOpen ? '' : 'none';
					advDevToggle.textContent = advDevOpen ? _('▾ Hide Advanced Options') : _('▸ Advanced Options (DHCP Static Lease, DUID/IAID & VPN Route)');
				}
			}, _('▸ Advanced Options (DHCP Static Lease, DUID/IAID & VPN Route)'));

			var devFormBox = E('div', { 'style': 'display:none;margin-top:16px' });
			var addManualBtn = E('button', {
				'class': 'cbi-button cbi-button-action',
				'click': function() {
					openDeviceForm(null, 'exempt');
				}
			}, _('+ Add Device Rule Manually'));

			var activeRowPolReset = null;
			var saveDevBtn = E('button', {
				'class': 'cbi-button cbi-button-add',
				'click': function(ev) {
					syncSmartToAdvanced();
					if (!dMac.value.trim() && !dIp.value.trim() && !dHost.value.trim() && !dDuid.value.trim()) {
						npNotify(_('Provide at least an IP, MAC, DUID, or Hostname.'), 'warning');
						return;
					}
					var payload = {
						name: dName.value,
						match_mode: dMatch.value,
						mac: dMac.value,
						ip: dIp.value,
						hostname: dHost.value,
						duid: dDuid.value,
						lease_time: dLease.value,
						ipv6_token: dIpv6Tok.value,
						set_tag: dSetTag.value,
						match_tag: dMatchTag.value,
						sync_dhcp: dSyncDHCP.checked,
						policy: dPolicy.value,
						period: dPeriod.value,
						download_kbps: parseInt(dDown.value || '0', 10),
						upload_kbps: parseInt(dUp.value || '0', 10),
						traffic_limit_mb: parseInt(dTraf.value || '0', 10),
						outgoing_iface: dOut.value,
						kill_switch: dKS.checked,
						enabled: dPolicy.value !== 'blocked'
					};
					var path = editingDevId !== null ? ('/devices/' + editingDevId) : '/devices';
					var method = editingDevId !== null ? 'PUT' : 'POST';
					runAction(ev.currentTarget, apiFetch(path, { method: method, body: JSON.stringify(payload) }), { reload: true });
				}
			}, _('Save'));
			var cancelDevBtn = E('button', {
				'class': 'cbi-button cbi-button-reset',
				'style': 'margin-left:8px',
				'click': function() {
					devFormBox.style.display = 'none';
					addManualBtn.style.display = '';
					if (activeRowPolReset) {
						activeRowPolReset();
						activeRowPolReset = null;
					}
				}
			}, _('Close'));

			function openDeviceForm(d, forcedPolicy, onCancelRowReset) {
				if (activeRowPolReset && activeRowPolReset !== onCancelRowReset) {
					activeRowPolReset();
				}
				activeRowPolReset = onCancelRowReset || null;
				devFormBox.style.display = '';
				addManualBtn.style.display = 'none';
				if (!d) {
					editingDevId = null;
					devFormHeading.textContent = _('Add Device Rule');
					saveDevBtn.textContent = _('Save Device');
					smartIdRow.style.display = '';
					dName.value = '';
					dSmart.value = '';
					dMatch.value = 'auto';
					dMac.value = '';
					dIp.value = '';
					dHost.value = '';
					dDuid.value = '';
					dLease.value = '12h';
					dIpv6Tok.value = '';
					dSetTag.value = '';
					dMatchTag.value = '';
					dSyncDHCP.checked = false;
					dPolicy.value = forcedPolicy || 'exempt';
					dPeriod.value = 'day';
					dDown.value = '10240';
					dUp.value = '5120';
					dTraf.value = '5000';
					setOutgoingSelectValue(dOut, '');
					dKS.checked = false;
					advDevOpen = false;
				} else {
					editingDevId = d.id;
					devFormHeading.textContent = _('Edit Device: ') + (d.name || d.ip || d.mac);
					saveDevBtn.textContent = _('Update Device');
					smartIdRow.style.display = 'none';
					dName.value = d.name || '';
					dSmart.value = d.ip || d.mac || d.hostname || '';
					dMatch.value = d.match_mode || 'auto';
					dMac.value = d.mac || '';
					dIp.value = d.ip || '';
					dHost.value = d.hostname || '';
					dDuid.value = d.duid || d.client_id || '';
					dLease.value = d.lease_time || '';
					dIpv6Tok.value = d.ipv6_token || '';
					dSetTag.value = d.set_tag || '';
					dMatchTag.value = d.match_tag || '';
					dSyncDHCP.checked = !!d.sync_dhcp;
					dPolicy.value = forcedPolicy || d.policy || 'global';
					dPeriod.value = d.period || 'day';
					dDown.value = String(d.download_kbps || globalCfg.download_kbps || 0);
					dUp.value = String(d.upload_kbps || globalCfg.upload_kbps || 0);
					dTraf.value = String(d.traffic_limit_mb || globalCfg.traffic_limit_mb || 0);
					setOutgoingSelectValue(dOut, d.outgoing_iface || '');
					dKS.checked = !!d.kill_switch;
					advDevOpen = !!(d.duid || d.client_id || d.sync_dhcp || d.outgoing_iface || d.kill_switch || d.set_tag || d.match_tag);
				}
				advDevBox.style.display = advDevOpen ? '' : 'none';
				advDevToggle.textContent = advDevOpen ? _('▾ Hide Advanced Options') : _('▸ Advanced Options (DHCP Static Lease, DUID/IAID & VPN Route)');
				toggleCustomDevInputs();
				devFormBox.scrollIntoView({ behavior: 'smooth', block: 'start' });
			}

			devFormBox.appendChild(devFormHeading);
			devFormBox.appendChild(E('div', { 'class': 'cbi-section-node' }, [
				cbiRow(_('Device Name'), _('Any easy label (optional).'), dName),
				smartIdRow,
				cbiRow(_('Rule'), _('Choose whether this device ignores global limits, has a custom limit, or is blocked.'), dPolicy),
				customPeriodRow,
				customQuotaRow,
				advDevToggle,
				advDevBox,
				E('div', { 'class': 'cbi-page-actions' }, [saveDevBtn, cancelDevBtn])
			]));

			var devSearch = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': _('Search name, IP, or MAC...'), 'style': 'min-width:200px' });
			var devFilter = E('select', { 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'all' }, _('All Devices')),
				E('option', { 'value': 'online' }, _('Online Only')),
				E('option', { 'value': 'over' }, _('Over Quota')),
				E('option', { 'value': 'exempt' }, _('Exempt')),
				E('option', { 'value': 'custom' }, _('Custom Rule')),
				E('option', { 'value': 'blocked' }, _('Blocked'))
			]);
			var devRows = [];
			function applyDevFilter() {
				var q = (devSearch.value || '').toLowerCase().trim();
				var fl = devFilter.value;
				devRows.forEach(function(item) {
					var matchQ = !q || item.text.indexOf(q) >= 0;
					var matchF = (fl === 'all') ||
						(fl === 'online' && item.d.online) ||
						(fl === 'over' && item.over) ||
						(fl === item.d.policy);
					item.tr.style.display = (matchQ && matchF) ? '' : 'none';
				});
			}
			devSearch.addEventListener('input', applyDevFilter);
			devFilter.addEventListener('change', applyDevFilter);

			var visibleDevices = deviceList.filter(function(d) { return d.policy !== 'unmanaged'; });
			var hiddenDevices = deviceList.filter(function(d) { return d.policy === 'unmanaged'; });
			var devTbl = E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, _('Device')),
					E('th', { 'class': 'th' }, _('IP / MAC')),
					E('th', { 'class': 'th' }, _('Rule')),
					E('th', { 'class': 'th' }, _('Usage / Quota')),
					E('th', { 'class': 'th' }, _('Outgoing VPN')),
					E('th', { 'class': 'th' }, _('Actions'))
				])
			]);
			visibleDevices.forEach(function(d) {
				var usedMBNum = (d.bytes_used || 0) / (1024 * 1024);
				var effLimitNum = d.policy === 'exempt' ? 0
					: (d.policy === 'custom' ? Number(d.traffic_limit_mb || 0)
					: (globalCfg.enabled ? Number(globalCfg.traffic_limit_mb || 0) : 0));
				var effLimit = effLimitNum > 0
					? fmtQuota(effLimitNum) + ' (' + ((d.policy === 'custom' ? d.period : globalCfg.period) || 'day') + ')'
					: '∞';
				var isOver = effLimitNum > 0 && usedMBNum >= effLimitNum;
				var badgeEls = [];
				var devStatusBadge = d.online ? npBadge(_('Online'), 'success') : npBadge(_('Offline'), 'muted');
				badgeEls.push(devStatusBadge);
				if (isOver) badgeEls.push(npBadge(_('Over Quota'), 'error'));
				if (d.is_randomized_mac) badgeEls.push(npBadge(_('Random MAC'), 'warning'));
				if (d.is_static_ip) badgeEls.push(npBadge(_('Static IP'), 'notice'));
				if (d.sync_dhcp) badgeEls.push(npBadge(_('DHCP Static'), 'notice'));

				var rowPol = E('select', { 'class': 'cbi-input-select', 'style': 'min-width:140px' }, [
					E('option', { 'value': 'global', 'selected': (!d.policy || d.policy === 'global') ? 'selected' : null }, _('Global Limit')),
					E('option', { 'value': 'exempt', 'selected': d.policy === 'exempt' ? 'selected' : null }, _('No Limit (Exempt)')),
					E('option', { 'value': 'unmanaged', 'selected': d.policy === 'unmanaged' ? 'selected' : null }, _('Hide / Unmanage')),
					E('option', { 'value': 'custom', 'selected': d.policy === 'custom' ? 'selected' : null }, _('Custom Limit...')),
					E('option', { 'value': 'blocked', 'selected': d.policy === 'blocked' ? 'selected' : null }, _('Blocked'))
				]);
				var rowOut = makeOutgoingSelect(null, d.outgoing_iface || '', _('Global'));
				rowOut.style.minWidth = '175px';
				var rowKS = E('input', { 'type': 'checkbox', 'checked': d.kill_switch ? 'checked' : null, 'title': _('Kill Switch') });

				function patchDev(payload, msg, reloadOnDone) {
					apiFetch('/devices/' + d.id, { method: 'PATCH', body: JSON.stringify(payload) })
						.then(function(res) {
							if (res && res.error) {
								npNotify(res.error, 'error');
							} else {
								npNotify(msg, 'success');
								if (reloadOnDone) refreshView();
							}
						}).catch(function(err) {
							npNotify((err && err.message) || _('Update failed'), 'error');
						});
				}
				rowPol.addEventListener('change', function() {
					if (rowPol.value === 'custom') {
						openDeviceForm(d, 'custom', function() { rowPol.value = d.policy || 'global'; });
						return;
					}
					d.policy = rowPol.value;
					patchDev({ policy: rowPol.value, enabled: rowPol.value !== 'blocked' }, _('Updated rule for ') + (d.name || d.ip || d.mac) + ': ' + rowPol.value, rowPol.value === 'unmanaged');
				});
				function saveDevOut() {
					patchDev({ outgoing_iface: rowOut.value, kill_switch: rowKS.checked }, _('Updated outgoing for ') + (d.name || d.ip || d.mac), false);
				}
				rowOut.addEventListener('change', saveDevOut);
				rowKS.addEventListener('change', saveDevOut);

				var actionBtn = d.online
					? E('button', {
						'class': 'cbi-button cbi-button-reset',
						'title': _('Hide and unmanage this online device from NetPilot'),
						'click': function(ev) {
							runAction(ev.currentTarget, apiFetch('/devices/' + d.id, {
								method: 'PATCH',
								body: JSON.stringify({ policy: 'unmanaged', enabled: true })
							}), { reload: true });
						}
					}, _('Hide'))
					: E('button', {
						'class': 'cbi-button cbi-button-remove',
						'click': function(ev) {
							var b = ev.currentTarget;
							confirmModal(_('Delete Device'), _('Delete device ') + (d.name || d.ip || d.mac) + '?', function() {
								runAction(b, apiFetch('/devices/' + d.id, { method: 'DELETE' }), { reload: true });
							});
						}
					}, _('Delete'));

				var devUsageText = E('div', {}, fmtQuota(usedMBNum) + ' / ' + effLimit);
				var devBarWrap = E('div', {});
				var initBar = npProgressBar(usedMBNum, effLimitNum);
				if (initBar) devBarWrap.appendChild(initBar);
				liveRefs.devUsageById[d.id] = { usageEl: devUsageText, barWrap: devBarWrap, statusEl: devStatusBadge };

				var trEl = E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [
						E('strong', {}, d.name || d.ip || d.mac || '-'),
						E('div', { 'style': 'font-size:12px;opacity:0.8;margin-top:2px' }, d.model || 'Generic Device'),
						E('div', { 'style': 'margin-top:3px' }, badgeEls)
					]),
					E('td', { 'class': 'td' }, [
						E('div', {}, d.ip || '-'),
						E('div', { 'style': 'font-size:12px;opacity:0.85' }, d.mac || '-'),
						d.duid ? E('div', { 'style': 'font-size:11px;opacity:0.7', 'title': d.duid }, 'DUID: ' + (d.duid.length > 18 ? d.duid.slice(0, 18) + '…' : d.duid)) : ''
					]),
					E('td', { 'class': 'td' }, rowPol),
					E('td', { 'class': 'td' }, [
						devUsageText,
						devBarWrap,
						E('button', {
							'class': 'cbi-button',
							'style': 'margin-top:4px;padding:2px 8px;font-size:12px',
							'click': function(ev) {
								runAction(ev.currentTarget, apiFetch('/devices/' + d.id + '/reset', { method: 'POST', body: '{}' }), { reload: true });
							}
						}, _('Reset'))
					]),
					E('td', { 'class': 'td' }, E('div', { 'style': 'display:flex;align-items:center;gap:6px;flex-wrap:wrap' }, [
						rowOut,
						E('label', { 'style': 'display:inline-flex;align-items:center;gap:3px;white-space:nowrap;cursor:pointer' }, [rowKS, _('KS')])
					])),
					E('td', { 'class': 'td' }, E('div', { 'style': 'display:flex;gap:6px;flex-wrap:wrap' }, [
						E('button', {
							'class': 'cbi-button cbi-button-edit',
							'click': function() { openDeviceForm(d, null); }
						}, _('Edit')),
						actionBtn
					]))
				]);
				devRows.push({ tr: trEl, d: d, over: isOver, text: ((d.name || '') + ' ' + (d.ip || '') + ' ' + (d.mac || '') + ' ' + (d.hostname || '')).toLowerCase() });
				devTbl.appendChild(trEl);
			});

			tabPanes.users.appendChild(E('div', { 'style': 'display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-top:20px' }, [
				E('h3', { 'style': 'margin:0' }, _('Connected & Tracked Devices')),
				E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;align-items:center' }, [devSearch, devFilter, addManualBtn])
			]));
			tabPanes.users.appendChild(npTableWrap(devTbl));

			if (hiddenDevices.length > 0) {
				var hidOpen = false;
				var hidTbl = E('table', { 'class': 'table', 'style': 'display:none;margin-top:8px' }, [
					E('tr', { 'class': 'tr table-titles' }, [
						E('th', { 'class': 'th' }, _('Hidden / Unmanaged Device')),
						E('th', { 'class': 'th' }, _('IP / MAC')),
						E('th', { 'class': 'th' }, _('Status')),
						E('th', { 'class': 'th' }, _('Actions'))
					])
				]);
				hiddenDevices.forEach(function(hd) {
					hidTbl.appendChild(E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td' }, E('strong', {}, hd.name || hd.ip || hd.mac || '-')),
						E('td', { 'class': 'td' }, (hd.ip || '-') + ' / ' + (hd.mac || '-')),
						E('td', { 'class': 'td' }, hd.online ? _('[Online · Unmanaged]') : _('[Offline · Unmanaged]')),
						E('td', { 'class': 'td' }, E('div', { 'style': 'display:flex;gap:6px;flex-wrap:wrap' }, [
							E('button', {
								'class': 'cbi-button cbi-button-apply',
								'click': function(ev) {
									runAction(ev.currentTarget, apiFetch('/devices/' + hd.id, {
										method: 'PATCH',
										body: JSON.stringify({ policy: 'global', enabled: true })
									}), { reload: true });
								}
							}, _('Restore to Global')),
							E('button', {
								'class': 'cbi-button cbi-button-remove',
								'click': function(ev) {
									runAction(ev.currentTarget, apiFetch('/devices/' + hd.id, { method: 'DELETE' }), { reload: true });
								}
							}, _('Delete'))
						]))
					]));
				});
				var hidToggle = E('a', {
					'href': '#',
					'style': 'display:inline-block;margin-top:10px;font-size:13px',
					'click': function(ev) {
						ev.preventDefault();
						hidOpen = !hidOpen;
						hidTbl.style.display = hidOpen ? '' : 'none';
						hidToggle.textContent = (hidOpen ? '▾ ' : '▸ ') + _('Hidden / Unmanaged Devices') + ' (' + hiddenDevices.length + ')';
					}
				}, '▸ ' + _('Hidden / Unmanaged Devices') + ' (' + hiddenDevices.length + ')');
				tabPanes.users.appendChild(hidToggle);
				tabPanes.users.appendChild(npTableWrap(hidTbl));
			}

			tabPanes.users.appendChild(devFormBox);
		} else {
		// --- TAB 1 (Captive Portal / Hybrid Modes): Users & Limits ---
			var uName = E('input', { 'id': 'u_name', 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'e.g. reza' });
		var uPass = E('input', { 'id': 'u_pass', 'type': 'password', 'class': 'cbi-input-text', 'placeholder': 'Password' });
		var uPassShow = E('input', { 'type': 'checkbox' });
		uPassShow.addEventListener('change', function() { uPass.type = uPassShow.checked ? 'text' : 'password'; });
		var uPassWrap = E('div', { 'style': 'display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap' }, [
			uPass,
			E('label', { 'style': 'display:inline-flex;align-items:center;gap:4px;font-size:12px;cursor:pointer' }, [uPassShow, _('Show')])
		]);
		var uMac = E('input', { 'id': 'u_mac', 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'AA:BB:CC:DD:EE:FF' });
		var uDown = E('input', { 'id': 'u_down', 'type': 'number', 'class': 'cbi-input-text', 'value': '2048' });
		var uUp = E('input', { 'id': 'u_up', 'type': 'number', 'class': 'cbi-input-text', 'value': '1024' });
		var uTraf = E('input', { 'id': 'u_traf', 'type': 'number', 'class': 'cbi-input-text', 'value': '1000' });
		var uOut = makeOutgoingSelect('u_out', '', _('System Default (or Global Outgoing)'));
		var uKS = E('input', { 'id': 'u_ks', 'type': 'checkbox' });
		var uExpType = E('select', { 'id': 'u_exptype', 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'unlimited' }, _('Unlimited')),
			E('option', { 'value': 'day' }, _('Day(s)')),
			E('option', { 'value': 'week' }, _('Week(s)')),
			E('option', { 'value': 'year' }, _('Year')),
			E('option', { 'value': 'years' }, _('Years')),
			E('option', { 'value': 'custom' }, _('Custom Date & Time'))
		]);
		var uExpVal = E('input', { 'id': 'u_expval', 'type': 'number', 'class': 'cbi-input-text', 'value': '1' });
		var uExpCal = E('select', { 'id': 'u_expcal', 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'gregorian' }, _('Gregorian (Miladi)')),
			E('option', { 'value': 'jalali' }, _('Jalali (Shamsi)')),
			E('option', { 'value': 'arabic' }, _('Arabic (Hijri / Ghamari)'))
		]);
		var uExpDate = E('input', { 'id': 'u_expdate', 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'YYYY-MM-DD HH:MM' });
		var uShared = E('input', { 'id': 'u_shared', 'type': 'number', 'class': 'cbi-input-text', 'value': '0', 'min': '0' });
		var uEnabled = E('input', { 'id': 'u_enabled', 'type': 'checkbox', 'checked': 'checked' });
		var uProfilePick = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': '' }, _('-- Apply a Profile Preset --'))
		]);
		profiles.forEach(function(pf) {
			uProfilePick.appendChild(E('option', { 'value': String(pf.id) }, pf.name + ' (' + fmtSpeed(pf.download_kbps) + ' / ' + fmtQuota(pf.traffic_limit_mb) + ')'));
		});
		uProfilePick.addEventListener('change', function() {
			var pid = parseInt(uProfilePick.value || '0', 10);
			var found = profiles.filter(function(pf) { return pf.id === pid; })[0];
			if (!found) return;
			uDown.value = String(found.download_kbps || 0);
			uUp.value = String(found.upload_kbps || 0);
			uTraf.value = String(found.traffic_limit_mb || 0);
			uExpType.value = found.expire_type || 'unlimited';
			uExpVal.value = String(found.expire_value || 1);
			uShared.value = String(found.shared_users || 0);
			setOutgoingSelectValue(uOut, found.outgoing_iface || '');
			uKS.checked = !!found.kill_switch;
			uDown.dispatchEvent(new Event('input'));
			uUp.dispatchEvent(new Event('input'));
			uTraf.dispatchEvent(new Event('input'));
		});

		var clockText = sysTime.gregorian
			? ('Gregorian: ' + sysTime.gregorian + ' | Jalali: ' + sysTime.jalali + ' | Arabic: ' + sysTime.arabic + ' (' + (sysTime.timezone || 'UTC') + ')')
			: _('Router clock synced when backend (:' + _npHttpPort + ') is running.');

		var editingUserId = null;
		var formHeading = E('h3', {}, _('Add / Edit User'));
		var saveUserBtn = E('button', {
			'class': 'cbi-button cbi-button-add',
			'click': function(ev) {
				if (!uName.value.trim()) {
					npNotify(_('Username is required.'), 'warning');
					return;
				}
				var payload = {
					username: uName.value.trim(),
					password: uPass.value,
					mac: uMac.value,
					download_kbps: parseInt(uDown.value || '0', 10),
					upload_kbps: parseInt(uUp.value || '0', 10),
					traffic_limit_mb: parseInt(uTraf.value || '0', 10),
					outgoing_iface: uOut.value,
					kill_switch: uKS.checked,
					expire_type: uExpType.value,
					expire_value: parseInt(uExpVal.value || '1', 10),
					expire_calendar: uExpCal.value,
					expire_date: uExpDate.value,
					shared_users: parseInt(uShared.value || '0', 10),
					enabled: uEnabled.checked
				};
				var path = editingUserId !== null ? ('/users/' + editingUserId) : '/users';
				var method = editingUserId !== null ? 'PUT' : 'POST';
				runAction(ev.currentTarget, apiFetch(path, { method: method, body: JSON.stringify(payload) }), { reload: true });
			}
		}, _('Add / Save User'));
		var cancelEditBtn = E('button', {
			'class': 'cbi-button cbi-button-reset',
			'style': 'display:none;margin-left:8px',
			'click': function() {
				userFormWrap.style.display = 'none';
				addUserToggleBtn.style.display = '';
				editingUserId = null;
				formHeading.textContent = _('Add / Edit User');
				saveUserBtn.textContent = _('Add / Save User');
				cancelEditBtn.style.display = 'none';
				uName.value = '';
				uPass.value = '';
				uPass.placeholder = 'Password';
				uMac.value = '';
				uDown.value = '2048';
				uUp.value = '1024';
				uTraf.value = '1000';
				setOutgoingSelectValue(uOut, '');
				uKS.checked = false;
				uExpType.value = 'unlimited';
				uExpVal.value = '1';
				uExpCal.value = 'gregorian';
				uExpDate.value = '';
				uEnabled.checked = true;
			}
		}, _('Cancel'));

		var userFormWrap = E('div', { 'style': 'display:none;margin:10px 0 16px 0' });
		var addUserToggleBtn = E('button', {
			'class': 'cbi-button cbi-button-action',
			'click': function() {
				openUserForm(null);
			}
		}, _('+ Add User'));
		var advUserOpen = false;
		var advUserBox = E('div', { 'style': 'display:none;border-top:1px dashed var(--border-color-medium,#ccc);margin-top:8px;padding-top:8px' }, [
			cbiRow(_('OpenWrt System Clock'), _('All expiration dates are converted to OpenWrt local time.'), E('span', {}, clockText)),
			cbiRow(_('Simultaneous Devices'), _('Maximum concurrent logins allowed for this account (0 = unlimited).'), uShared),
			cbiRow(_('Outgoing Interface'), [
				_('Route this user via WireGuard (wg0), OpenVPN (tun0), OpenConnect, or WAN. ')
			].concat(makeVpnPkgHints()), uOut),
			cbiRow(_('VPN Kill Switch'), _('Block external internet traffic if the selected outgoing tunnel goes down.'), uKS),
			cbiRow(_('Expiration Policy'), _('Set unlimited, relative duration, or exact custom date/time.'), uExpType),
			cbiRow(_('Expiration Count'), _('Number of days/weeks/years (for relative policy).'), uExpVal),
			cbiRow(_('Expiration Calendar'), _('Calendar used for Custom Date & Time.'), uExpCal),
			cbiRow(_('Custom Expire Date/Time'), _('Format: YYYY-MM-DD HH:MM in chosen calendar (e.g. 1405-09-15 23:59).'), uExpDate)
		]);
		var advUserToggle = E('a', {
			'href': '#',
			'style': 'display:inline-block;margin:6px 0 8px 0;font-size:13px',
			'click': function(ev) {
				ev.preventDefault();
				advUserOpen = !advUserOpen;
				advUserBox.style.display = advUserOpen ? '' : 'none';
				advUserToggle.textContent = advUserOpen ? _('▾ Hide Advanced Options') : _('▸ Advanced Options (Simultaneous, VPN & Expiry)');
			}
		}, _('▸ Advanced Options (Simultaneous, VPN & Expiry)'));

		var userForm = E('div', { 'class': 'cbi-section-node' }, [
			cbiRow(_('Apply Profile Preset'), _('Optionally fill speed, quota, expiry, and shared devices from a reusable profile.'), uProfilePick),
			cbiRow(_('Username'), _('Account username for captive portal login.'), uName),
			cbiRow(_('Password'), _('Account password (optional when editing).'), uPassWrap),
			cbiRow(_('Download Limit (Kbps)'), [
				_('Maximum download bandwidth in Kbps (0 = unlimited). For traffic shaping, install '),
				pkgLink('tc-tiny', pkgPath),
				_(' and '),
				pkgLink('kmod-sched-core', pkgPath),
				'.'
			], bindHint(uDown, function(v) { return '≈ ' + fmtSpeed(v); })),
			cbiRow(_('Upload Limit (Kbps)'), _('Maximum upload bandwidth in Kbps (0 = unlimited).'), bindHint(uUp, function(v) { return '≈ ' + fmtSpeed(v); })),
			cbiRow(_('Traffic Quota (MB)'), _('Total allowed traffic in MB (0 = unlimited).'), bindHint(uTraf, function(v) { return '≈ ' + fmtQuota(v); })),
			cbiRow(_('Account Enabled'), _('Uncheck to suspend this user without deleting.'), uEnabled),
			advUserToggle,
			advUserBox,
			E('div', { 'class': 'cbi-page-actions' }, [saveUserBtn, cancelEditBtn])
		]);

		function openUserForm(u, prefill) {
			userFormWrap.style.display = '';
			addUserToggleBtn.style.display = 'none';
			cancelEditBtn.style.display = '';
			if (!u) {
				editingUserId = null;
				formHeading.textContent = (prefill && prefill.heading) || _('Add User');
				saveUserBtn.textContent = _('Add / Save User');
				uName.value = (prefill && prefill.username) || '';
				uPass.value = '';
				uPass.placeholder = (prefill && prefill.passPlaceholder) || _('Password');
				uMac.value = (prefill && prefill.mac) || '';
				uDown.value = '2048';
				uUp.value = '1024';
				uTraf.value = '1000';
				setOutgoingSelectValue(uOut, '');
				uKS.checked = false;
				uExpType.value = 'unlimited';
				uExpVal.value = '1';
				uExpCal.value = 'gregorian';
				uExpDate.value = '';
				uShared.value = '0';
				uEnabled.checked = true;
				advUserOpen = false;
			} else {
				editingUserId = u.id;
				formHeading.textContent = _('Edit User: ') + u.username;
				saveUserBtn.textContent = _('Update User');
				uName.value = u.username || '';
				uPass.value = '';
				uPass.placeholder = _('Leave blank to keep password');
				uMac.value = u.mac || '';
				uDown.value = String(u.download_kbps || 0);
				uUp.value = String(u.upload_kbps || 0);
				uTraf.value = String(u.traffic_limit_mb || 0);
				setOutgoingSelectValue(uOut, u.outgoing_iface || '');
				uKS.checked = !!u.kill_switch;
				uExpType.value = u.expire_type || 'unlimited';
				uExpVal.value = String(u.expire_value || 1);
				uExpCal.value = u.expire_calendar || 'gregorian';
				uExpDate.value = u.expire_date || '';
				uShared.value = String(u.shared_users || 0);
				uEnabled.checked = !!u.enabled;
				advUserOpen = !!(u.outgoing_iface || u.kill_switch || (u.expire_type && u.expire_type !== 'unlimited') || (u.shared_users && u.shared_users > 0));
			}
			advUserBox.style.display = advUserOpen ? '' : 'none';
			advUserToggle.textContent = advUserOpen ? _('▾ Hide Advanced Options') : _('▸ Advanced Options (Simultaneous, VPN & Expiry)');
			userFormWrap.scrollIntoView({ behavior: 'smooth', block: 'start' });
			if (prefill && prefill.focusPass) uPass.focus();
		}

		userFormWrap.appendChild(formHeading);
		userFormWrap.appendChild(userForm);

		var userSearch = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': _('Search username...'), 'style': 'min-width:180px' });
		var userFilter = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'all' }, _('All Users')),
			E('option', { 'value': 'pending' }, _('Pending Approval') + (pendingUsers.length ? ' (' + pendingUsers.length + ')' : '')),
			E('option', { 'value': 'enabled' }, _('Enabled')),
			E('option', { 'value': 'disabled' }, _('Disabled'))
		]);
		var userRowsMeta = [];
		function applyUserFilter() {
			var q = (userSearch.value || '').toLowerCase().trim();
			var fl = userFilter.value;
			userRowsMeta.forEach(function(item) {
				var mq = !q || item.text.indexOf(q) >= 0;
				var mf = (fl === 'all') ||
					(fl === 'pending' && item.u.pending_approval) ||
					(fl === 'enabled' && item.u.enabled && !item.u.pending_approval) ||
					(fl === 'disabled' && !item.u.enabled && !item.u.pending_approval);
				item.tr.style.display = (mq && mf) ? '' : 'none';
			});
		}
		userSearch.addEventListener('input', applyUserFilter);
		userFilter.addEventListener('change', applyUserFilter);

		var tbl = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('User')),
				E('th', { 'class': 'th' }, _('Speed (D/U)')),
				E('th', { 'class': 'th' }, _('Traffic (Used/Limit)')),
				E('th', { 'class': 'th' }, _('Outgoing & Kill Switch')),
				E('th', { 'class': 'th' }, _('Expires')),
				E('th', { 'class': 'th' }, _('Actions'))
			])
		]);
		users.forEach(function(u) {
			var rowOut = makeOutgoingSelect(null, u.outgoing_iface || '', _('Default'));
			rowOut.style.minWidth = '175px';
			var rowKS = E('input', { 'type': 'checkbox', 'checked': u.kill_switch ? 'checked' : null, 'title': _('VPN Kill Switch') });
			function saveRowOutgoing() {
				rowOut.disabled = true;
				rowKS.disabled = true;
				apiFetch('/users/' + u.id, {
					method: 'PATCH',
					body: JSON.stringify({ outgoing_iface: rowOut.value, kill_switch: rowKS.checked })
				}).then(function(res) {
					rowOut.disabled = false;
					rowKS.disabled = false;
					if (res && res.error) {
						npNotify(_('Update failed: ') + res.error, 'error');
					} else {
						npNotify(_('Updated outgoing interface for ') + u.username + ': ' + (rowOut.value || _('Default')) + (rowKS.checked ? ' [KS]' : ''), 'success');
					}
				}).catch(function() {
					rowOut.disabled = false;
					rowKS.disabled = false;
				});
			}
			rowOut.addEventListener('change', saveRowOutgoing);
			rowKS.addEventListener('change', saveRowOutgoing);

			var uUsageEl = E('div', {}, fmtQuota(u.traffic_used_mb) + ' / ' + fmtQuota(u.traffic_limit_mb));
			var uBarWrap = E('div', {});
			var uInitBar = npProgressBar(u.traffic_used_mb, u.traffic_limit_mb);
			if (uInitBar) uBarWrap.appendChild(uInitBar);
			liveRefs.userUsageById[u.id] = { usageEl: uUsageEl, barWrap: uBarWrap };

			var uTr = E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, [
					u.username + (u.is_guest ? ' (guest)' : ''), ' ',
					u.pending_approval ? npBadge(_('Pending Approval'), 'warning') : '',
					(!u.enabled && !u.pending_approval) ? E('span', { 'style': 'margin-left:6px;opacity:0.75' }, '[' + _('Disabled') + ']') : ''
				]),
				E('td', { 'class': 'td' }, fmtSpeed(u.download_kbps) + ' / ' + fmtSpeed(u.upload_kbps)),
				E('td', { 'class': 'td' }, [
					uUsageEl,
					uBarWrap
				]),
				E('td', { 'class': 'td' }, E('div', { 'style': 'display:flex;align-items:center;gap:8px;flex-wrap:wrap' }, [
					rowOut,
					E('label', { 'style': 'display:inline-flex;align-items:center;gap:4px;white-space:nowrap;cursor:pointer' }, [rowKS, _('KS')])
				])),
				E('td', { 'class': 'td' }, u.expire_type === 'unlimited' ? _('Unlimited') : fmtExpiry(u.expires_at)),
				E('td', { 'class': 'td' }, E('div', { 'style': 'display:flex;gap:6px;flex-wrap:wrap' }, [
					u.pending_approval ? E('button', {
						'class': 'cbi-button cbi-button-apply',
						'click': function(ev) {
							runAction(ev.currentTarget, apiFetch('/users/' + u.id + '/approve', { method: 'POST', body: '{}' }), { reload: true });
						}
					}, _('Approve')) : '',
					E('button', {
						'class': 'cbi-button cbi-button-edit',
						'click': function() { openUserForm(u); }
					}, _('Edit')),
					E('button', {
						'class': 'cbi-button cbi-button-remove',
						'click': function(ev) {
							var b = ev.currentTarget;
							confirmModal(_('Delete User'), _('Delete user ') + u.username + '?', function() {
								runAction(b, apiFetch('/users/' + u.id, { method: 'DELETE' }), { reload: true });
							});
						}
					}, _('Delete'))
				]))
			]);
			userRowsMeta.push({ tr: uTr, u: u, text: (u.username || '').toLowerCase() });
			tbl.appendChild(uTr);
		});

		// Active Sessions (live captive portal sessions with Kick/Disconnect)
		var sessTbl = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Username')),
				E('th', { 'class': 'th' }, _('IP / MAC')),
				E('th', { 'class': 'th' }, _('Session Usage')),
				E('th', { 'class': 'th' }, _('Connected Since')),
				E('th', { 'class': 'th' }, _('Actions'))
			])
		]);
		function renderSessRows() {
			while (sessTbl.children.length > 1) sessTbl.removeChild(sessTbl.lastChild);
			if (sessions.length === 0) {
				sessTbl.appendChild(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td', 'colspan': '5', 'style': 'opacity:0.7' }, _('No active captive portal sessions.'))
				]));
				return;
			}
			sessions.forEach(function(sess) {
				var sMB = ((Number(sess.bytes_in || 0) + Number(sess.bytes_out || 0)) / (1024 * 1024));
				sessTbl.appendChild(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, E('strong', {}, sess.username)),
					E('td', { 'class': 'td' }, (sess.ip || '-') + ' / ' + (sess.mac || '-')),
					E('td', { 'class': 'td' }, fmtQuota(sMB)),
					E('td', { 'class': 'td' }, fmtExpiry(sess.started_at).replace(/ \(.*\)$/, '')),
					E('td', { 'class': 'td' }, E('button', {
						'class': 'cbi-button cbi-button-remove',
						'click': function(ev) {
							var b = ev.currentTarget;
							confirmModal(_('Disconnect Session'), _('Disconnect active session for ') + sess.username + ' (' + (sess.ip || sess.mac) + ')?', function() {
								runAction(b, apiFetch('/sessions/' + sess.id, { method: 'DELETE' }), { reload: true });
							});
						}
					}, _('Disconnect')))
				]));
			});
		}
		renderSessRows();
		liveRefs.renderSessRows = renderSessRows;

		// Vouchers Batch Generator & Table
		var vCount = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': '10', 'min': '1', 'max': '200', 'style': 'width:80px' });
		var vPrefix = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': 'NP', 'placeholder': 'Prefix', 'style': 'width:80px' });
		var vBatch = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'Batch label (e.g. Cafe-Dec)' });
		var vProf = E('select', { 'class': 'cbi-input-select' });
		profiles.forEach(function(pf) {
			vProf.appendChild(E('option', { 'value': String(pf.id) }, pf.name + ' (' + fmtSpeed(pf.download_kbps) + ', ' + fmtQuota(pf.traffic_limit_mb) + ')'));
		});
		var vTbl = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Code')),
				E('th', { 'class': 'th' }, _('Status')),
				E('th', { 'class': 'th' }, _('Batch')),
				E('th', { 'class': 'th' }, _('Speed / Quota')),
				E('th', { 'class': 'th' }, _('Expires')),
				E('th', { 'class': 'th' }, _('Actions'))
			])
		]);
		vouchers.slice(0, 50).forEach(function(v) {
			var stKind = v.status === 'active' ? 'success' : (v.status === 'unused' ? 'notice' : 'error');
			vTbl.appendChild(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, E('code', { 'style': 'font-weight:700' }, v.code)),
				E('td', { 'class': 'td' }, npBadge(v.status, stKind)),
				E('td', { 'class': 'td' }, v.batch_label || '-'),
				E('td', { 'class': 'td' }, fmtSpeed(v.download_kbps) + ' / ' + fmtQuota(v.traffic_limit_mb)),
				E('td', { 'class': 'td' }, v.expires_at ? fmtExpiry(v.expires_at) : (v.expire_type + ' (' + (v.expire_value || 1) + ')')),
				E('td', { 'class': 'td' }, E('button', {
					'class': 'cbi-button cbi-button-remove',
					'click': function(ev) {
						runAction(ev.currentTarget, apiFetch('/vouchers/' + v.id, { method: 'DELETE' }), { reload: true });
					}
				}, _('Delete')))
			]));
		});
		var exportCsvBtn = E('button', {
			'class': 'cbi-button cbi-button-action',
			'click': function(ev) {
				var btn = ev.currentTarget;
				btn.disabled = true;
				var hdrs = {};
				var tok = getSessionToken();
				if (tok) hdrs['X-LuCI-Session'] = tok;
				fetch(API + '/vouchers/export.csv', { headers: hdrs })
					.then(function(r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.blob(); })
					.then(function(blob) {
						btn.disabled = false;
						var url = URL.createObjectURL(blob);
						var a = document.createElement('a');
						a.href = url;
						a.download = 'netpilot-vouchers.csv';
						document.body.appendChild(a); a.click(); document.body.removeChild(a);
						URL.revokeObjectURL(url);
					}).catch(function(err) {
						btn.disabled = false;
						npNotify((err && err.message) || _('Export failed'), 'error');
					});
			}
		}, _('Export CSV'));

		tabPanes.users.appendChild(E('div', { 'style': 'display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-top:8px' }, [
			E('h3', { 'style': 'margin:0' }, _('Registered Users') + ' (' + users.length + ')'),
			E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;align-items:center' }, [userSearch, userFilter, addUserToggleBtn])
		]));
		tabPanes.users.appendChild(userFormWrap);
		tabPanes.users.appendChild(npTableWrap(tbl));

		if (isHybrid) {
			var hDevTbl = E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, _('Device')),
					E('th', { 'class': 'th' }, _('IP / MAC')),
					E('th', { 'class': 'th' }, _('Portal Access'))
				])
			]);
			if (deviceList.length === 0) {
				hDevTbl.appendChild(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td', 'colspan': '3', 'style': 'opacity:0.7' }, _('No LAN/WLAN devices discovered yet.'))
				]));
			} else {
				deviceList.forEach(function(d) {
					var hBadges = [d.online ? npBadge(_('Online'), 'success') : npBadge(_('Offline'), 'muted')];
					if (d.policy === 'exempt' || d.policy === 'unmanaged') {
						hBadges.push(npBadge(_('Whitelisted'), 'notice'));
					} else if (d.policy === 'blocked') {
						hBadges.push(npBadge(_('Blocked'), 'error'));
					}

					var hPolOpts = [
						E('option', { 'value': 'global', 'selected': (!d.policy || d.policy === 'global' || d.policy === 'custom') ? 'selected' : null }, _('Require Portal Login')),
						E('option', { 'value': 'exempt', 'selected': d.policy === 'exempt' ? 'selected' : null }, _('Whitelist — No Login')),
						E('option', { 'value': 'blocked', 'selected': d.policy === 'blocked' ? 'selected' : null }, _('Blocked'))
					];
					if (d.policy === 'unmanaged') {
						hPolOpts.push(E('option', { 'value': 'unmanaged', 'selected': 'selected' }, _('Whitelist — No Login (Unmanaged)')));
					}
					var hPol = E('select', { 'class': 'cbi-input-select', 'style': 'min-width:190px' }, hPolOpts);
					hPol.addEventListener('change', function() {
						var val = hPol.value;
						apiFetch('/devices/' + d.id, {
							method: 'PATCH',
							body: JSON.stringify({ policy: val, enabled: val !== 'blocked' })
						}).then(function(res) {
							if (res && res.error) {
								npNotify(res.error, 'error');
							} else {
								npNotify(_('Updated access for ') + (d.name || d.ip || d.mac), 'success');
							}
						}).catch(function(err) {
							npNotify((err && err.message) || _('Update failed'), 'error');
						});
					});

					hDevTbl.appendChild(E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td' }, [
							E('strong', {}, d.name || d.ip || d.mac || '-'),
							E('div', { 'style': 'margin-top:3px' }, hBadges)
						]),
						E('td', { 'class': 'td' }, [
							E('div', {}, d.ip || '-'),
							E('div', { 'style': 'font-size:12px;opacity:0.85' }, d.mac || '-')
						]),
						E('td', { 'class': 'td' }, hPol)
					]));
				});
			}
			tabPanes.users.appendChild(E('h3', { 'style': 'margin-top:24px' }, _('Device Whitelist (No Login)') + ' (' + deviceList.length + ')'));
			tabPanes.users.appendChild(E('div', { 'class': 'cbi-section-descr' }, _('Whitelist trusted devices (e.g. TV, printer, admin PC) so they skip the captive portal login, or block them. All other devices authenticate using a username, password, or voucher.')));
			tabPanes.users.appendChild(npTableWrap(hDevTbl));
		}

		var sessHeading = E('h3', { 'style': 'margin-top:24px' }, _('Active Sessions') + ' (' + sessions.length + ')');
		liveRefs.sessCountEl = sessHeading;
		tabPanes.users.appendChild(sessHeading);
		tabPanes.users.appendChild(npTableWrap(sessTbl));

		var vGenOpen = false;
		var vGenBox = E('div', { 'class': 'cbi-section-node', 'style': 'display:none;margin:8px 0 10px 0' }, [
			cbiRow(_('Generate Batch'), _('Create printable one-time voucher codes based on a Profile plan.'), E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;align-items:center' }, [
				vProf, vCount, vPrefix, vBatch,
				E('button', {
					'class': 'cbi-button cbi-button-add',
					'click': function(ev) {
						runAction(ev.currentTarget, apiFetch('/vouchers/generate', {
							method: 'POST',
							body: JSON.stringify({
								profile_id: parseInt(vProf.value || '0', 10),
								count: parseInt(vCount.value || '10', 10),
								prefix: vPrefix.value || 'NP',
								batch_label: vBatch.value || ''
							})
						}), { notify: _('Vouchers generated!'), reload: true });
					}
				}, _('Generate'))
			]))
		]);
		var vGenToggleBtn = E('button', {
			'class': 'cbi-button cbi-button-action',
			'click': function() {
				vGenOpen = !vGenOpen;
				vGenBox.style.display = vGenOpen ? '' : 'none';
				vGenToggleBtn.textContent = vGenOpen ? _('Close Generator') : _('+ Generate Vouchers');
			}
		}, _('+ Generate Vouchers'));
		tabPanes.users.appendChild(E('div', { 'style': 'display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-top:24px' }, [
			E('h3', { 'style': 'margin:0' }, _('Vouchers') + ' (' + vouchers.length + ')'),
			E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;align-items:center' }, [vGenToggleBtn, exportCsvBtn])
		]));
		tabPanes.users.appendChild(vGenBox);
		tabPanes.users.appendChild(npTableWrap(vTbl));
		}
		};

		// --- TAB 2 BUILDER (Lazy): Guest Portal & Branding ---
		tabBuilders.guest = function() {
		var gEn = E('input', { 'id': 'g_en', 'type': 'checkbox', 'checked': guest.enabled ? 'checked' : null });
		var gAllowReg = E('input', { 'id': 'g_allow_reg', 'type': 'checkbox', 'checked': guest.allow_register ? 'checked' : null });
		var gReqApprove = E('input', { 'id': 'g_req_approve', 'type': 'checkbox', 'checked': (guest.require_approval !== false) ? 'checked' : null });
		var gDown = E('input', { 'id': 'g_down', 'type': 'number', 'class': 'cbi-input-text', 'value': guest.download_kbps || 2048 });
		var gUp = E('input', { 'id': 'g_up', 'type': 'number', 'class': 'cbi-input-text', 'value': guest.upload_kbps || 1024 });
		var gTraf = E('input', { 'id': 'g_traf', 'type': 'number', 'class': 'cbi-input-text', 'value': guest.traffic_limit_mb || 500 });
		var gOut = makeOutgoingSelect('g_out', guest.outgoing_iface || '', _('System Default (or Global Outgoing)'));
		var gKS = E('input', { 'id': 'g_ks', 'type': 'checkbox', 'checked': guest.kill_switch ? 'checked' : null });

		if (isQuotaOnly) {
			tabPanes.guest.appendChild(E('h3', {}, _('Guest Login Disabled in Mode A (Quota & Speed Only)')));
			tabPanes.guest.appendChild(E('div', { 'class': 'cbi-section-node' }, [
				E('p', { 'style': 'padding:10px 0' }, _('Captive Portal is currently off. Global hourly/daily/weekly/yearly speed & volume limits and per-device exemptions are configured in the "Devices & Quotas" tab.'))
			]));
		} else {
			tabPanes.guest.appendChild(E('h3', {}, _('Guest Captive Portal Setup')));
			tabPanes.guest.appendChild(E('div', { 'class': 'cbi-section-node' }, [
				cbiRow(_('Enable Guest Login'), _('Allow unauthenticated Wi-Fi users to click "Continue as Guest".'), gEn),
				cbiRow(_('Allow Self-Registration'), _('Enable /portal/register so new users can create an account using the Guest speed/quota defaults.'), gAllowReg),
				cbiRow(_('Require Admin Approval'), _('Hold new self-registrations in Pending state until approved by the OpenWrt administrator in NetPilot.'), gReqApprove),
				cbiRow(_('Guest Download Limit (Kbps)'), _('Maximum download speed for guest sessions.'), gDown),
				cbiRow(_('Guest Upload Limit (Kbps)'), _('Maximum upload speed for guest sessions.'), gUp),
				cbiRow(_('Guest Traffic Quota (MB)'), _('Maximum traffic per guest session.'), gTraf),
				cbiRow(_('Guest Outgoing Interface'), _('Optional WireGuard/OpenVPN/OpenConnect/WAN interface for guest traffic.'), gOut),
				cbiRow(_('Guest Kill Switch'), _('Drop guest WAN traffic if the guest outgoing tunnel goes down.'), gKS),
				E('div', { 'class': 'cbi-page-actions' }, [
					E('button', {
						'class': 'cbi-button cbi-button-apply',
						'click': function(ev) {
							runAction(ev.currentTarget, apiFetch('/guest', {
								method: 'PUT',
								body: JSON.stringify({
									enabled: gEn.checked,
									allow_register: gAllowReg.checked,
									require_approval: gReqApprove.checked,
									download_kbps: parseInt(gDown.value || '0', 10),
									upload_kbps: parseInt(gUp.value || '0', 10),
									traffic_limit_mb: parseInt(gTraf.value || '0', 10),
									expire_type: 'day',
									expire_value: 1,
									outgoing_iface: gOut.value,
									kill_switch: gKS.checked
								})
							}), { notify: _('Guest settings saved.') });
						}
					}, _('Save Guest Config'))
				])
			]));
		}

		// Portal Theme Section (template.zip download & theme.zip upload)
		var themeFile = E('input', { 'id': 'theme_zip', 'type': 'file', 'accept': '.zip' });
		var themeDesc = themeStatus.custom
			? _('Custom theme active: ') + (themeStatus.files || []).join(', ')
			: _('Default OpenWrt LuCI-styled theme active (index, login, status, register, 4xx, 5xx).');
		var portalUrl = buildPortalUrl(certStatus.present && window.location.protocol === 'https:');
		var dlTplBtn = E('button', {
			'class': 'cbi-button cbi-button-action',
			'click': function(ev) {
				var btn = ev.currentTarget;
				btn.disabled = true;
				var hdrs = {};
				var tok = getSessionToken();
				if (tok) hdrs['X-LuCI-Session'] = tok;
				fetch(API + '/theme/template.zip', { headers: hdrs })
					.then(function(r) {
						if (r.status === 401) { refreshView(); throw new Error('Authentication required'); }
						if (!r.ok) throw new Error('HTTP ' + r.status);
						return r.blob();
					})
					.then(function(blob) {
						btn.disabled = false;
						var url = URL.createObjectURL(blob);
						var a = document.createElement('a');
						a.href = url;
						a.download = 'template.zip';
						document.body.appendChild(a);
						a.click();
						document.body.removeChild(a);
						URL.revokeObjectURL(url);
					})
					.catch(function(err) {
						btn.disabled = false;
						npNotify((err && err.message) || _('Download failed'), 'error');
					});
			}
		}, _('Download template.zip'));

		// Portal Quick Branding, Language/RTL, ToS, Timeouts, MAC Cookie & RFC 8910 Option 114
		var psIdle = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': String(portalSettings.idle_timeout_min || 0), 'min': '0' });
		var psKeep = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': String(portalSettings.keepalive_timeout_min || 0), 'min': '0' });
		var psCookieEn = E('input', { 'type': 'checkbox', 'checked': portalSettings.mac_cookie_enabled !== false ? 'checked' : null });
		var psCookieTTL = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': String(portalSettings.mac_cookie_timeout_min || 1440), 'min': '1' });
		var psOpt114 = E('input', { 'type': 'checkbox', 'checked': portalSettings.option114_enabled ? 'checked' : null });
		var psRadAcct = E('input', { 'type': 'checkbox', 'checked': portalSettings.radius_accounting ? 'checked' : null });
		var psLang = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'en', 'selected': (!portalSettings.lang || portalSettings.lang === 'en') ? 'selected' : null }, 'English'),
			E('option', { 'value': 'fa', 'selected': portalSettings.lang === 'fa' ? 'selected' : null }, 'فارسی (Persian)'),
			E('option', { 'value': 'ar', 'selected': portalSettings.lang === 'ar' ? 'selected' : null }, 'العربية (Arabic)')
		]);
		var psDir = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'ltr', 'selected': portalSettings.dir !== 'rtl' ? 'selected' : null }, 'LTR (Left to Right)'),
			E('option', { 'value': 'rtl', 'selected': portalSettings.dir === 'rtl' ? 'selected' : null }, 'RTL (Right to Left)')
		]);
		var psColor = E('input', { 'type': 'color', 'value': portalSettings.brand_color || '#0069d6', 'style': 'height:32px;width:56px;padding:2px' });
		var psLogo = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': portalSettings.brand_logo_url || '', 'placeholder': '/luci-static/bootstrap/logo.svg or https://...' });
		var psWelcome = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': portalSettings.welcome_text || '', 'placeholder': _('Optional welcome message (defaults to OpenWrt description)') });
		var psRedir = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': portalSettings.redirect_url || '', 'placeholder': 'https://example.com (optional post-login URL)' });
		var psTosEn = E('input', { 'type': 'checkbox', 'checked': portalSettings.tos_enabled ? 'checked' : null });
		var psTosText = E('textarea', { 'class': 'cbi-input-textarea', 'rows': '2', 'style': 'width:100%;max-width:480px' }, portalSettings.tos_text || 'By connecting, you agree to acceptable network usage terms.');

		tabPanes.guest.appendChild(E('h3', { 'style': 'margin-top:20px' }, _('Quick Branding, Timeouts, ToS & Standards')));
		tabPanes.guest.appendChild(E('div', { 'class': 'cbi-section-node' }, [
			cbiRow(_('Language & Direction'), _('Sets HTML lang/dir attributes on portal pages (supports RTL for Persian/Arabic).'), E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap' }, [psLang, psDir])),
			cbiRow(_('Accent Color'), _('Primary button/brand accent color applied cleanly without editing HTML.'), psColor),
			cbiRow(_('Custom Logo URL'), _('Optional logo URL or router path (leave blank for OpenWrt logo).'), psLogo),
			cbiRow(_('Welcome Message'), _('Subtitle shown on the captive portal card.'), psWelcome),
			cbiRow(_('Post-Login Redirect URL'), _('Optional website to open after successful sign-in (defaults to /portal/status).'), psRedir),
			cbiRow(_('Terms of Service'), _('Require users to check an agreement box before connecting.'), E('div', { 'style': 'display:flex;flex-direction:column;gap:6px' }, [
				E('label', { 'style': 'display:inline-flex;align-items:center;gap:6px' }, [psTosEn, _('Require Terms of Service acceptance')]),
				psTosText
			])),
			cbiRow(_('Idle / Keepalive Timeout (min)'), _('Auto-disconnect idle or unreachable clients (0 = disabled).'), E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;align-items:center' }, [
				E('span', {}, _('Idle:')), psIdle,
				E('span', {}, _('Keepalive:')), psKeep
			])),
			cbiRow(_('MAC Cookie Auto-Login'), _('Remember authenticated MAC addresses for automatic reconnect (MikroTik-style).'), E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;align-items:center' }, [
				E('label', { 'style': 'display:inline-flex;align-items:center;gap:6px' }, [psCookieEn, _('Enabled')]),
				E('span', {}, _('TTL (min):')), psCookieTTL
			])),
			cbiRow(_('Modern Standards & Accounting'), _('Enable RFC 8910 DHCP Option 114 advertisement and async FreeRADIUS Accounting (Start/Interim/Stop).'), E('div', { 'style': 'display:flex;gap:14px;flex-wrap:wrap' }, [
				E('label', { 'style': 'display:inline-flex;align-items:center;gap:6px' }, [psOpt114, _('DHCP Option 114 (RFC 8910)')]),
				E('label', { 'style': 'display:inline-flex;align-items:center;gap:6px' }, [psRadAcct, _('Send RADIUS Accounting')])
			])),
			E('div', { 'class': 'cbi-page-actions' }, [
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': function(ev) {
						runAction(ev.currentTarget, apiFetch('/portal-settings', {
							method: 'PUT',
							body: JSON.stringify({
								idle_timeout_min: parseInt(psIdle.value || '0', 10),
								keepalive_timeout_min: parseInt(psKeep.value || '0', 10),
								mac_cookie_enabled: psCookieEn.checked,
								mac_cookie_timeout_min: parseInt(psCookieTTL.value || '1440', 10),
								tos_enabled: psTosEn.checked,
								tos_text: psTosText.value,
								redirect_url: psRedir.value.trim(),
								lang: psLang.value,
								dir: psDir.value,
								brand_color: psColor.value,
								brand_logo_url: psLogo.value.trim(),
								welcome_text: psWelcome.value.trim(),
								option114_enabled: psOpt114.checked,
								radius_accounting: psRadAcct.checked
							})
						}), { notify: _('Portal settings saved!') });
					}
				}, _('Save Portal Settings'))
			])
		]));

		tabPanes.guest.appendChild(E('h3', { 'style': 'margin-top:20px' }, _('Captive Portal Theme (template.zip / theme.zip)')));
		tabPanes.guest.appendChild(E('div', { 'class': 'cbi-section-node' }, [
			cbiRow(_('Active Theme'), _('Download template.zip (index.html, login.html, status.html, register.html, 4xx.html, 5xx.html, portal.css, portal.js) and upload customized theme.zip.'), E('span', {}, themeDesc)),
			cbiRow(_('Template & Preview'), _('Start from the OpenWrt-styled multi-page portal theme.'), E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap' }, [
				dlTplBtn,
				E('a', { 'class': 'cbi-button', 'href': portalUrl, 'target': '_blank' }, _('Preview Portal'))
			])),
			cbiRow(_('Upload Custom Theme'), _('Select a .zip archive containing index.html, CSS, and favicon.'), themeFile),
			E('div', { 'class': 'cbi-page-actions' }, [
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': function(ev) {
						if (!themeFile.files || !themeFile.files.length) {
							npNotify(_('Please choose a theme.zip file first.'), 'warning');
							return;
						}
						var btn = ev.currentTarget;
						var fd = new FormData();
						fd.append('theme', themeFile.files[0]);
						var upHdrs = {};
						var tok = getSessionToken();
						if (tok) upHdrs['X-LuCI-Session'] = tok;
						var reqOpts = { method: 'POST', headers: upHdrs, body: fd };
						if (typeof AbortSignal !== 'undefined' && AbortSignal.timeout) {
							reqOpts.signal = AbortSignal.timeout(60000);
						}
						btn.disabled = true;
						fetch(API + '/theme/upload', reqOpts)
							.then(function(r) {
								if (r.status === 401) { refreshView(); throw new Error('Authentication required'); }
								return r.text().then(function(txt) {
									var j = {};
									if (txt) { try { j = JSON.parse(txt); } catch (e) { j = { error: txt }; } }
									if (!r.ok && !j.error) j.error = 'HTTP ' + r.status;
									return j;
								});
							})
							.then(function(res) {
								if (res && res.error) {
									btn.disabled = false;
									npNotify('Theme Error: ' + res.error, 'error');
								} else {
									npNotify(_('Custom theme applied!'), 'success');
									refreshView();
								}
							})
							.catch(function(err) {
								btn.disabled = false;
								npNotify((err && err.message) || _('Theme upload failed'), 'error');
							});
					}
				}, _('Upload & Apply theme.zip')),
				E('button', {
					'class': 'cbi-button cbi-button-reset',
					'style': 'margin-left:8px',
					'click': function(ev) {
						runAction(ev.currentTarget, apiFetch('/theme', { method: 'DELETE' }), {
							notify: _('Restored default OpenWrt LuCI theme.'),
							reload: true
						});
					}
				}, _('Reset to Default'))
			])
		]));
		};

		// --- TAB 3 BUILDER (Lazy): Access & Profiles (Walled Garden, Profiles, Multi-VLAN Zones) ---
		tabBuilders.access = function() {
		var wgEntry = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'IP, CIDR, domain.com, or MAC' });
		var wgKind = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': '' }, _('Auto-detect')),
			E('option', { 'value': 'ip' }, _('IP / CIDR')),
			E('option', { 'value': 'domain' }, _('Domain')),
			E('option', { 'value': 'mac' }, _('MAC Bypass'))
		]);
		var wgComment = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': _('Optional note (e.g. Payment Gateway)') });
		var wgTbl = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Entry')),
				E('th', { 'class': 'th' }, _('Type')),
				E('th', { 'class': 'th' }, _('Comment')),
				E('th', { 'class': 'th' }, _('Status')),
				E('th', { 'class': 'th' }, _('Actions'))
			])
		]);
		if (walledGarden.length === 0) {
			wgTbl.appendChild(E('tr', { 'class': 'tr' }, [E('td', { 'class': 'td', 'colspan': '5', 'style': 'opacity:0.7' }, _('No walled garden entries configured.'))]));
		} else {
			walledGarden.forEach(function(item) {
				var tog = E('input', { 'type': 'checkbox', 'checked': item.enabled ? 'checked' : null });
				tog.addEventListener('change', function() {
					apiFetch('/walled-garden/' + item.id, { method: 'PATCH', body: JSON.stringify({ enabled: tog.checked }) })
						.then(function() { npNotify(_('Updated walled garden entry.'), 'success'); });
				});
				wgTbl.appendChild(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, E('code', {}, item.entry)),
					E('td', { 'class': 'td' }, npBadge(item.kind, 'notice')),
					E('td', { 'class': 'td' }, item.comment || '-'),
					E('td', { 'class': 'td' }, tog),
					E('td', { 'class': 'td' }, E('button', {
						'class': 'cbi-button cbi-button-remove',
						'click': function(ev) {
							runAction(ev.currentTarget, apiFetch('/walled-garden/' + item.id, { method: 'DELETE' }), { reload: true });
						}
					}, _('Delete')))
				]));
			});
		}

		// Profiles
		var pfName = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'e.g. Gold 20M' });
		var pfDown = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': '4096', 'style': 'width:95px' });
		var pfUp = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': '2048', 'style': 'width:95px' });
		var pfQuota = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': '2000', 'style': 'width:95px' });
		var pfExpType = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'day' }, _('Day(s)')),
			E('option', { 'value': 'week' }, _('Week(s)')),
			E('option', { 'value': 'year' }, _('Year(s)')),
			E('option', { 'value': 'unlimited' }, _('Unlimited'))
		]);
		var pfExpVal = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': '1', 'style': 'width:70px' });
		var pfShared = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': '1', 'style': 'width:70px' });
		var pfTbl = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Profile Name')),
				E('th', { 'class': 'th' }, _('Speed (D/U)')),
				E('th', { 'class': 'th' }, _('Quota')),
				E('th', { 'class': 'th' }, _('Expiry')),
				E('th', { 'class': 'th' }, _('Shared')),
				E('th', { 'class': 'th' }, _('Actions'))
			])
		]);
		profiles.forEach(function(pf) {
			pfTbl.appendChild(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, E('strong', {}, pf.name)),
				E('td', { 'class': 'td' }, fmtSpeed(pf.download_kbps) + ' / ' + fmtSpeed(pf.upload_kbps)),
				E('td', { 'class': 'td' }, fmtQuota(pf.traffic_limit_mb)),
				E('td', { 'class': 'td' }, pf.expire_type === 'unlimited' ? _('Unlimited') : (pf.expire_value + ' ' + pf.expire_type)),
				E('td', { 'class': 'td' }, pf.shared_users > 0 ? String(pf.shared_users) : '∞'),
				E('td', { 'class': 'td' }, E('button', {
					'class': 'cbi-button cbi-button-remove',
					'click': function(ev) {
						runAction(ev.currentTarget, apiFetch('/profiles/' + pf.id, { method: 'DELETE' }), { reload: true });
					}
				}, _('Delete')))
			]));
		});

		// Zones (Multi-VLAN)
		var zName = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'e.g. GuestVLAN' });
		var zIfaces = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'e.g. br-guest,eth0.20' });
		var zMode = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'captive_portal' }, _('Captive Portal')),
			E('option', { 'value': 'hybrid' }, _('Hybrid')),
			E('option', { 'value': 'quota_only' }, _('Quota Only'))
		]);
		var zTbl = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Zone')),
				E('th', { 'class': 'th' }, _('Interfaces')),
				E('th', { 'class': 'th' }, _('Mode')),
				E('th', { 'class': 'th' }, _('Actions'))
			])
		]);
		if (zones.length === 0) {
			zTbl.appendChild(E('tr', { 'class': 'tr' }, [E('td', { 'class': 'td', 'colspan': '4', 'style': 'opacity:0.7' }, _('No custom zones defined. Using global listen interfaces & mode.'))]));
		} else {
			zones.forEach(function(z) {
				zTbl.appendChild(E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, E('strong', {}, z.name)),
					E('td', { 'class': 'td' }, z.ifaces),
					E('td', { 'class': 'td' }, z.mode),
					E('td', { 'class': 'td' }, E('button', {
						'class': 'cbi-button cbi-button-remove',
						'click': function(ev) {
							runAction(ev.currentTarget, apiFetch('/zones/' + z.id, { method: 'DELETE' }), { reload: true });
						}
					}, _('Delete')))
				]));
			});
		}

		// Internal / LAN / Samba / NFS / Passwall Quota Exhaustion Policy
		var ltAllowSamba = E('input', { 'type': 'checkbox', 'checked': portalSettings.allow_samba_after_quota !== false ? 'checked' : null });
		var ltAllowNFS = E('input', { 'type': 'checkbox', 'checked': portalSettings.allow_nfs_after_quota !== false ? 'checked' : null });
		var ltBlockLAN = E('input', { 'type': 'checkbox', 'checked': portalSettings.block_lan_after_quota ? 'checked' : null });
		var ltCountLAN = E('input', { 'type': 'checkbox', 'checked': portalSettings.count_lan_traffic ? 'checked' : null });
		var ltLimitLAN = E('input', { 'type': 'checkbox', 'checked': portalSettings.limit_lan_traffic ? 'checked' : null });
		var ltLocalCIDRs = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': portalSettings.local_cidrs || '', 'placeholder': 'e.g. 192.168.2.0/24, 10.10.0.0/24' });
		var ltProxyPorts = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': portalSettings.proxy_ports || '', 'placeholder': 'e.g. 1070, 1080 (optional)' });

		tabPanes.access.appendChild(E('h3', {}, _('Quota Exhaustion & Internal Traffic (LAN / Samba / NFS / Passwall)')));
		tabPanes.access.appendChild(E('div', { 'class': 'cbi-section-node' }, [
			cbiRow(_('Local Services After Quota'), _('By default, only Internet and VPN access are blocked when quota runs out. Samba and NFS remain available for local file transfers.'), E('div', { 'style': 'display:flex;flex-direction:column;gap:6px' }, [
				E('label', { 'style': 'display:inline-flex;align-items:center;gap:6px' }, [ltAllowSamba, _('Allow Samba / SMB (TCP 139, 445 · UDP 137, 138)')]),
				E('label', { 'style': 'display:inline-flex;align-items:center;gap:6px' }, [ltAllowNFS, _('Allow NFS (TCP/UDP 111, 2049, 32777–32780)')])
			])),
			cbiRow(_('Internal LAN-to-LAN Traffic'), _('Control file sharing between local devices (e.g. phone ↔ laptop, local NAS) across auto-detected LAN subnets.'), E('div', { 'style': 'display:flex;flex-direction:column;gap:6px' }, [
				E('label', { 'style': 'display:inline-flex;align-items:center;gap:6px' }, [ltBlockLAN, _('Block internal LAN-to-LAN traffic after quota expires (default: OFF — keep LAN open)')]),
				E('label', { 'style': 'display:inline-flex;align-items:center;gap:6px' }, [ltCountLAN, _('Count internal LAN-to-LAN traffic toward Internet quota (default: OFF — preserve Internet quota)')]),
				E('label', { 'style': 'display:inline-flex;align-items:center;gap:6px' }, [ltLimitLAN, _('Apply upload/download speed limits to internal LAN-to-LAN traffic (default: OFF — full LAN speed)')])
			])),
			cbiRow(_('Extra Local Subnets (Optional)'), _('Additional internal CIDRs exempt from Internet quota (never add Passwall FakeIP 198.18.0.0/15 or VPN subnets).'), ltLocalCIDRs),
			cbiRow(_('Explicit Local Proxy Ports (Optional)'), _('Transparent Passwall/Passwall2 TPROXY & REDIRECT traffic is already metered & blocked automatically before proxy hooks (prerouting -200/-190, postrouting +150). Add non-transparent local SOCKS/HTTP proxy ports here if clients connect directly to the router IP.'), ltProxyPorts),
			E('div', { 'class': 'cbi-page-actions' }, [
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': function(ev) {
						runAction(ev.currentTarget, apiFetch('/portal-settings', {
							method: 'PUT',
							body: JSON.stringify({
								allow_samba_after_quota: ltAllowSamba.checked,
								allow_nfs_after_quota: ltAllowNFS.checked,
								block_lan_after_quota: ltBlockLAN.checked,
								count_lan_traffic: ltCountLAN.checked,
								limit_lan_traffic: ltLimitLAN.checked,
								local_cidrs: ltLocalCIDRs.value.trim(),
								proxy_ports: ltProxyPorts.value.trim()
							})
						}), { notify: _('Internal traffic & quota policy saved and applied.'), reload: true });
					}
				}, _('Save Local Traffic Policy'))
			])
		]));

		tabPanes.access.appendChild(E('h3', { 'style': 'margin-top:24px' }, _('Walled Garden (Pre-Auth Allowlist)')));
		tabPanes.access.appendChild(E('div', { 'class': 'cbi-section-node' }, [
			cbiRow(_('Add Entry'), _('Allow unauthenticated access to specific IPs, CIDRs, domains, or bypass MACs.'), E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;align-items:center' }, [
				wgEntry, wgKind, wgComment,
				E('button', {
					'class': 'cbi-button cbi-button-add',
					'click': function(ev) {
						runAction(ev.currentTarget, apiFetch('/walled-garden', {
							method: 'POST',
							body: JSON.stringify({ entry: wgEntry.value, kind: wgKind.value, comment: wgComment.value })
						}), { reload: true });
					}
				}, _('Add'))
			]))
		]));
		tabPanes.access.appendChild(npTableWrap(wgTbl));

		tabPanes.access.appendChild(E('h3', { 'style': 'margin-top:24px' }, _('User Profiles / Plans (Reusable Presets)')));
		tabPanes.access.appendChild(E('div', { 'class': 'cbi-section-node' }, [
			cbiRow(_('Add Profile'), _('Name, Down Kbps, Up Kbps, Quota MB, Expiry, Shared Devices.'), E('div', { 'style': 'display:flex;gap:6px;flex-wrap:wrap;align-items:center' }, [
				pfName, pfDown, pfUp, pfQuota, pfExpType, pfExpVal, pfShared,
				E('button', {
					'class': 'cbi-button cbi-button-add',
					'click': function(ev) {
						runAction(ev.currentTarget, apiFetch('/profiles', {
							method: 'POST',
							body: JSON.stringify({
								name: pfName.value,
								download_kbps: parseInt(pfDown.value || '0', 10),
								upload_kbps: parseInt(pfUp.value || '0', 10),
								traffic_limit_mb: parseInt(pfQuota.value || '0', 10),
								expire_type: pfExpType.value,
								expire_value: parseInt(pfExpVal.value || '1', 10),
								shared_users: parseInt(pfShared.value || '0', 10)
							})
						}), { reload: true });
					}
				}, _('Add Profile'))
			]))
		]));
		tabPanes.access.appendChild(npTableWrap(pfTbl));

		tabPanes.access.appendChild(E('h3', { 'style': 'margin-top:24px' }, _('Zones (Multi-VLAN Interfaces)')));
		tabPanes.access.appendChild(E('div', { 'class': 'cbi-section-node' }, [
			cbiRow(_('Add Zone'), _('Attach additional VLANs/bridges to NetPilot captive portal.'), E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;align-items:center' }, [
				zName, zIfaces, zMode,
				E('button', {
					'class': 'cbi-button cbi-button-add',
					'click': function(ev) {
						runAction(ev.currentTarget, apiFetch('/zones', {
							method: 'POST',
							body: JSON.stringify({ name: zName.value, ifaces: zIfaces.value, mode: zMode.value })
						}), { reload: true });
					}
				}, _('Add Zone'))
			]))
		]));
		tabPanes.access.appendChild(npTableWrap(zTbl));
		};

		// --- TAB 4 BUILDER (Lazy): Settings & Network ---
		tabBuilders.network = function() {
		var ifChoices = {};
		var ifOrder = [];
		var seenListen = {};
		netDevices.forEach(function(devObj) {
			var name = devObj && devObj.getName ? devObj.getName() : '';
			if (!name || name === 'lo' || (devObj.getType && devObj.getType() === 'alias')) return;
			seenListen[name] = true;
			ifChoices[name] = renderOpenWrtChoice(name, devObj, null, null, true);
			ifOrder.push(name);
		});
		(ifaces.available || ['br-lan']).forEach(function(name) {
			if (!name || seenListen[name]) return;
			seenListen[name] = true;
			ifChoices[name] = renderOpenWrtChoice(name, null, null, null, true);
			ifOrder.push(name);
		});
		var devSelect = new ui.Dropdown(ifaces.selected || ['br-lan'], ifChoices, {
			multiple: true,
			optional: true,
			sort: ifOrder,
			select_placeholder: E('em', _('unspecified')),
			display_items: 3,
			dropdown_items: 6
		});
		var ifWrap = E('div', {});
		Promise.resolve(devSelect.render()).then(function(el) { ifWrap.appendChild(el); });

		var wizDeps = wizard.dependencies || [];
		var radiusInstalled = wizDeps.some(function(d) { return d.name === 'freeradius3' && d.installed; });
		var reqRadiusMods = ['freeradius3-mod-files', 'freeradius3-mod-pap', 'freeradius3-mod-chap', 'freeradius3-mod-mschap', 'freeradius3-mod-expiration'];
		if (wizard.openwrt_major !== '22') reqRadiusMods.push('libopenssl-legacy');
		var missingRadiusMods = radiusInstalled
			? wizDeps.filter(function(d) { return !d.installed && reqRadiusMods.indexOf(d.name) >= 0; })
			: [];
		var wizList = E('ul', { 'style': 'margin:0;padding-left:18px' });
		wizDeps.forEach(function(d) {
			var liChildren = [
				d.installed ? npBadge(_('OK'), 'success') : npBadge(_('MISSING'), 'error'),
				' ',
				E('strong', {}, d.name)
			];
			if (d.purpose) {
				liChildren.push(' — ' + d.purpose);
			}
			if (d.installed && d.detail) {
				liChildren.push(' (' + d.detail + ')');
			}
			if (!d.installed && d.name !== 'nftables/iptables') {
				liChildren.push(' — ', _('Install '), pkgLink(d.name, pkgPath));
			}
			wizList.appendChild(E('li', { 'style': 'margin-bottom:4px' }, liChildren));
		});

		var curMode = uciConfig.mode || 'quota_only';
		var cfgMode = E('select', { 'id': 'cfg_mode', 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'quota_only', 'selected': curMode === 'quota_only' ? 'selected' : null }, _('Mode A: Devices & Quotas (No Captive Portal)')),
			E('option', { 'value': 'captive_portal', 'selected': curMode === 'captive_portal' ? 'selected' : null }, _('Mode B: Captive Portal (Login & Vouchers)')),
			E('option', { 'value': 'hybrid', 'selected': curMode === 'hybrid' ? 'selected' : null }, _('Hybrid: Captive Portal + Device Whitelist'))
		]);
		var cfgListen = E('input', { 'id': 'cfg_listen', 'type': 'text', 'class': 'cbi-input-text', 'value': uciConfig.listen || _npListenAddr, 'placeholder': ':8085' });
		var cfgTlsListen = E('input', { 'id': 'cfg_tls_listen', 'type': 'text', 'class': 'cbi-input-text', 'value': uciConfig.tls_listen || _npTlsListenAddr, 'placeholder': ':8443' });
		var curRadMode = uciConfig.radius_mode || 'off';
		var cfgRadMode = E('select', { 'id': 'cfg_rad_mode', 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'off', 'selected': curRadMode === 'off' ? 'selected' : null }, _('Off — Local file store only (never touch /etc/freeradius3)')),
			E('option', { 'value': 'managed', 'selected': curRadMode === 'managed' ? 'selected' : null }, _('Managed — Non-destructive sync to local FreeRADIUS')),
			E('option', { 'value': 'external', 'selected': curRadMode === 'external' ? 'selected' : null }, _('External — True RADIUS NAS (MySQL/SQLite/PG/LDAP via FreeRADIUS)'))
		]);
		var cfgRadServer = E('input', { 'id': 'cfg_rad_server', 'type': 'text', 'class': 'cbi-input-text', 'value': uciConfig.radius_server || '127.0.0.1', 'placeholder': '127.0.0.1' });
		var cfgRadAcctServer = E('input', { 'id': 'cfg_rad_acct_server', 'type': 'text', 'class': 'cbi-input-text', 'value': uciConfig.radius_acct_server || '', 'placeholder': _('same as auth server') });
		var cfgRadAuthPort = E('input', { 'id': 'cfg_rad_auth_port', 'type': 'number', 'class': 'cbi-input-text', 'value': String(uciConfig.radius_auth_port || 1812), 'style': 'width:90px' });
		var cfgRadAcctPort = E('input', { 'id': 'cfg_rad_acct_port', 'type': 'number', 'class': 'cbi-input-text', 'value': String(uciConfig.radius_acct_port || 1813), 'style': 'width:90px' });
		var cfgRadCoA = E('input', { 'id': 'cfg_rad_coa', 'type': 'text', 'class': 'cbi-input-text', 'value': (uciConfig.radius_coa_listen !== undefined ? uciConfig.radius_coa_listen : '127.0.0.1:3799'), 'placeholder': '127.0.0.1:3799' });
		var cfgRadCoAClients = E('input', { 'id': 'cfg_rad_coa_clients', 'type': 'text', 'class': 'cbi-input-text', 'value': uciConfig.radius_coa_clients || '', 'placeholder': _('loopback + RADIUS server(s)') });
		var cfgRadNAS = E('input', { 'id': 'cfg_rad_nas', 'type': 'text', 'class': 'cbi-input-text', 'value': uciConfig.radius_nas_id || 'netpilot', 'placeholder': 'netpilot' });
		var cfgRadNASIP = E('input', { 'id': 'cfg_rad_nas_ip', 'type': 'text', 'class': 'cbi-input-text', 'value': uciConfig.radius_nas_ip || '', 'placeholder': _('auto outbound IPv4') });
		var cfgRadReqMA = E('input', { 'id': 'cfg_rad_req_ma', 'type': 'checkbox', 'checked': uciConfig.radius_require_msg_auth !== false ? 'checked' : null });
		var cfgRadAcctOnOff = E('input', { 'id': 'cfg_rad_acct_on_off', 'type': 'checkbox', 'checked': uciConfig.radius_acct_on_off ? 'checked' : null });
		var cfgSecret = E('input', { 'id': 'cfg_secret', 'type': 'password', 'class': 'cbi-input-text', 'value': uciConfig.radius_secret || '', 'placeholder': _('run: netpilot secret -apply') });
		var cfgSecretShow = E('input', { 'type': 'checkbox' });
		cfgSecretShow.addEventListener('change', function() { cfgSecret.type = cfgSecretShow.checked ? 'text' : 'password'; });
		var cfgSecretWrap = E('div', { 'style': 'display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap' }, [
			cfgSecret,
			E('label', { 'style': 'display:inline-flex;align-items:center;gap:4px;font-size:12px;cursor:pointer' }, [cfgSecretShow, _('Show')])
		]);
		var cfgDefaultOut = makeOutgoingSelect('cfg_default_out', uciConfig.default_outgoing || '', _('System Default Routing Table'));
		var cfgDefaultKS = E('input', { 'id': 'cfg_default_ks', 'type': 'checkbox', 'checked': uciConfig.default_kill_switch ? 'checked' : null });

		tabPanes.network.appendChild(E('h3', {}, _('Service Status, Operating Mode & UCI Config (/etc/config/netpilot)')));
		tabPanes.network.appendChild(E('div', { 'class': 'cbi-section-node' }, [
			cbiRow(_('Service Control'), _('NetPilot is disabled after install until started manually. Use Stop & Disable to turn NetPilot off cleanly.'), E('div', { 'style': 'display:flex;align-items:center;gap:8px;flex-wrap:wrap' }, [
				E('span', { 'style': 'font-weight:bold;color:var(--success-color-high,#15803d)' }, _('Running') + (svcInfo && svcInfo.enabled ? _(' (Auto-start Enabled)') : '')),
				E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': function(ev) {
						var b = ev.currentTarget;
						b.disabled = true;
						callRcInit('netpilot', 'restart').then(function() {
							window.setTimeout(function() { refreshView(); }, 1500);
						}).catch(function(err) {
							b.disabled = false;
							npNotify((err && err.message) || _('Restart failed'), 'error');
						});
					}
				}, _('Restart Service')),
				E('button', {
					'class': 'cbi-button cbi-button-remove',
					'click': function(ev) {
						var b = ev.currentTarget;
						b.disabled = true;
						callUciSet('netpilot', 'main', { 'enabled': '0' })
							.then(function() { return callUciCommit('netpilot'); })
							.catch(function() { return null; })
							.then(function() { return callRcInit('netpilot', 'disable'); })
							.catch(function() { return null; })
							.then(function() { return callRcInit('netpilot', 'stop'); })
							.catch(function() { return null; })
							.then(function() {
								window.setTimeout(function() { refreshView(); }, 600);
							});
					}
				}, _('Stop & Disable Service'))
			])),
			cbiRow(_('Operating Mode'), _('Editable via LuCI or UCI CLI (uci set netpilot.main.mode=...).'), cfgMode),
			cbiRow(_('HTTP Listen Address'), _('Bind address and port for API & captive portal HTTP server (UCI: netpilot.main.listen, e.g. :8085 or 0.0.0.0:9090).'), cfgListen),
			cbiRow(_('HTTPS Listen Address'), _('Bind address and port for HTTPS server when a TLS certificate is installed (UCI: netpilot.main.tls_listen, e.g. :8443).'), cfgTlsListen),
			cbiRow(_('RADIUS Mode'), _('Off keeps NetPilot local. Managed and External both treat NetPilot strictly as a RADIUS Client / NAS — NetPilot never silently edits /etc/freeradius3, syncs users, or restarts radiusd. Use optional netpilot-radius-bridge wizard (preview first, explicit approval required) only when you want NetPilot to assist with local FreeRADIUS setup.'), cfgRadMode),
			cbiRow(_('RADIUS Auth Server & Port'), _('Authentication server IP/host and UDP port (default 1812).'), E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;align-items:center' }, [cfgRadServer, cfgRadAuthPort])),
			cbiRow(_('RADIUS Acct Server & Port'), _('Optional separate accounting server host and UDP port (default 1813). Blank uses Auth server.'), E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;align-items:center' }, [cfgRadAcctServer, cfgRadAcctPort])),
			cbiRow(_('RADIUS CoA / Disconnect Listen'), _('UDP address where NetPilot listens for RFC 3576/5176 Disconnect & CoA packets (blank disables).'), cfgRadCoA),
			cbiRow(_('CoA Allowed Source Clients'), _('Comma-separated IP/CIDR allowlist for incoming CoA/Disconnect packets. Blank restricts to loopback and configured RADIUS server(s).'), cfgRadCoAClients),
			cbiRow(_('RADIUS NAS-Identifier & NAS-IP'), _('Deterministic NAS identity sent in Access-Request & Accounting-Request packets (explicit IPv4 recommended for remote servers).'), E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;align-items:center' }, [cfgRadNAS, cfgRadNASIP])),
			cbiRow(_('Require Message-Authenticator'), _('Strict BlastRADIUS / RFC 5176 protection on auth & CoA/Disconnect packets (recommended ON; uncheck only for legacy servers).'), cfgRadReqMA),
			cbiRow(_('Emit Accounting-On / Off'), _('Send RFC 2866 Accounting-On at daemon start and Accounting-Off on clean shutdown via the persistent outbox.'), cfgRadAcctOnOff),
			cbiRow(_('FreeRADIUS Secret'), _('Shared secret in UCI (netpilot.main.radius_secret). Tip: run "netpilot secret -apply" over SSH.'), cfgSecretWrap),
			cbiRow(_('Default Outgoing Interface'), [
				_('Optional default VPN/WAN interface for users without a specific override (UCI: netpilot.main.default_outgoing). ')
			].concat(makeVpnPkgHints()), cfgDefaultOut),
			cbiRow(_('Default VPN Kill Switch'), _('Drop non-local user traffic if Default Outgoing Interface goes down.'), cfgDefaultKS),
			E('div', { 'class': 'cbi-page-actions' }, [
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': function(ev) {
						var btn = ev.currentTarget;
						var prevMode = uciConfig.mode;
						var reqListen = (cfgListen.value || '').trim();
						var reqTlsListen = (cfgTlsListen.value || '').trim();
						btn.disabled = true;
						apiFetch('/config', {
							method: 'PUT',
							timeout: 30000,
							body: JSON.stringify({
								enabled: true,
								mode: cfgMode.value,
								listen: reqListen,
								tls_listen: reqTlsListen,
								radius_mode: cfgRadMode.value,
								radius_server: cfgRadServer.value.trim(),
								radius_acct_server: cfgRadAcctServer.value.trim(),
								radius_auth_port: parseInt(cfgRadAuthPort.value || '1812', 10),
								radius_acct_port: parseInt(cfgRadAcctPort.value || '1813', 10),
								radius_coa_listen: cfgRadCoA.value.trim(),
								radius_coa_clients: cfgRadCoAClients.value.trim(),
								radius_nas_id: cfgRadNAS.value.trim(),
								radius_nas_ip: cfgRadNASIP.value.trim(),
								radius_require_msg_auth: cfgRadReqMA.checked,
								radius_acct_on_off: cfgRadAcctOnOff.checked,
								radius_secret: cfgSecret.value,
								default_outgoing: cfgDefaultOut.value,
								default_kill_switch: cfgDefaultKS.checked
							})
						}).then(function(res) {
							if (res && res.error) {
								btn.disabled = false;
								npNotify(res.error, 'error');
								return;
							}
							if (res && res.restart_required) {
								configureEndpoints(res.listen || reqListen, res.tls_listen || reqTlsListen);
								npNotify(_('Port updated. Restarting NetPilot service...'), 'info', 4000);
								return callRcInit('netpilot', 'restart').catch(function() { return null; }).then(function() {
									var tries = 0;
									function waitNewPort() {
										apiFetch('/health').then(function() {
											refreshView();
										}).catch(function() {
											tries++;
											if (tries < 15) window.setTimeout(waitNewPort, 400);
											else refreshView();
										});
									}
									window.setTimeout(waitNewPort, 600);
								});
							}
							btn.disabled = false;
							npNotify(_('Configuration saved.'), 'success');
							if (cfgMode.value !== prevMode) {
								window.setTimeout(function() { refreshView(); }, 350);
							}
						}).catch(function(err) {
							btn.disabled = false;
							npNotify(friendlyFetchError(err), 'error');
						});
					}
				}, _('Save UCI Config'))
			])
		]));

		var radTestUser = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': _('username'), 'style': 'width:150px' });
		var radTestPass = E('input', { 'type': 'password', 'class': 'cbi-input-text', 'placeholder': _('password'), 'style': 'width:150px' });
		var radTestOut = E('span', { 'style': 'font-size:12px;margin-left:6px' }, '');
		var radTestBtn = E('button', {
			'class': 'cbi-button cbi-button-action',
			'click': function(ev) {
				var btn = ev.currentTarget;
				var u = (radTestUser.value || '').trim();
				if (!u) { npNotify(_('Enter a RADIUS username to test.'), 'warning'); return; }
				btn.disabled = true;
				radTestOut.textContent = _('Testing...');
				radTestOut.style.color = '';
				apiFetch('/radius/test', {
					method: 'POST',
					body: JSON.stringify({
						username: u,
						password: radTestPass.value || '',
						server: cfgRadServer.value.trim(),
						auth_port: parseInt(cfgRadAuthPort.value || '1812', 10),
						secret: cfgSecret.value,
						nas_id: cfgRadNAS.value.trim()
					})
				}).then(function(res) {
					btn.disabled = false;
					if (res && res.accepted) {
						var limMB = res.traffic_limit_bytes ? Math.round(res.traffic_limit_bytes / (1024 * 1024)) + ' MB' : _('unlimited');
						var txt = _('ACCEPTED') + ' — ' + (res.download_kbps || 0) + '/' + (res.upload_kbps || 0) + ' Kbps, ' + limMB + (res.filter_id ? (', out=' + res.filter_id) : '');
						radTestOut.textContent = txt;
						radTestOut.style.color = 'var(--success-color-high,#15803d)';
						npNotify(txt, 'success', 6000);
					} else if (res && res.challenge) {
						radTestOut.textContent = _('Access-Challenge: ') + (res.reply_message || '');
						radTestOut.style.color = 'var(--warn-color-high,#b45309)';
						npNotify(radTestOut.textContent, 'warning', 6000);
					} else {
						var msg = _('REJECTED') + ((res && res.reply_message) ? (': ' + res.reply_message) : ((res && res.error) ? (': ' + res.error) : ''));
						radTestOut.textContent = msg;
						radTestOut.style.color = 'var(--error-color-high,#b91c1c)';
						npNotify(msg, 'error', 6000);
					}
				}).catch(function(err) {
					btn.disabled = false;
					var msg = friendlyFetchError(err);
					radTestOut.textContent = msg;
					radTestOut.style.color = 'var(--error-color-high,#b91c1c)';
					npNotify(msg, 'error');
				});
			}
		}, _('Test Auth'));

		var radCoaUser = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': _('username or IP'), 'style': 'width:150px' });
		var radCoaDown = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'placeholder': _('Down Kbps'), 'style': 'width:105px' });
		var radCoaUp = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'placeholder': _('Up Kbps'), 'style': 'width:105px' });
		var radCoaQuota = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'placeholder': _('Quota MB'), 'style': 'width:100px' });
		var radCoaOut = E('span', { 'style': 'font-size:12px;margin-left:6px' }, '');
		var radCoaBtn = E('button', {
			'class': 'cbi-button cbi-button-action',
			'click': function(ev) {
				var btn = ev.currentTarget;
				var target = (radCoaUser.value || '').trim();
				if (!target) { npNotify(_('Enter a username or IP for live CoA.'), 'warning'); return; }
				var payload = {};
				if (/^\d{1,3}(\.\d{1,3}){3}$/.test(target)) payload.ip = target;
				else payload.username = target;
				if (radCoaDown.value !== '') payload.download_kbps = parseInt(radCoaDown.value, 10);
				if (radCoaUp.value !== '') payload.upload_kbps = parseInt(radCoaUp.value, 10);
				if (radCoaQuota.value !== '') payload.traffic_limit_mb = parseInt(radCoaQuota.value, 10);
				if (cfgRadCoA.value.trim()) payload.addr = cfgRadCoA.value.trim();
				if (cfgSecret.value) payload.secret = cfgSecret.value;
				btn.disabled = true;
				radCoaOut.textContent = _('Sending CoA...');
				radCoaOut.style.color = '';
				apiFetch('/radius/coa', { method: 'POST', body: JSON.stringify(payload) }).then(function(res) {
					btn.disabled = false;
					if (res && res.ok) {
						radCoaOut.textContent = res.message || 'CoA-ACK';
						radCoaOut.style.color = 'var(--success-color-high,#15803d)';
						npNotify(_('CoA applied: ') + (res.message || 'CoA-ACK'), 'success', 5000);
					} else {
						var msg = (res && (res.error || res.message)) || 'CoA-NAK';
						radCoaOut.textContent = msg;
						radCoaOut.style.color = 'var(--error-color-high,#b91c1c)';
						npNotify(msg, 'error', 6000);
					}
				}).catch(function(err) {
					btn.disabled = false;
					var msg = friendlyFetchError(err);
					radCoaOut.textContent = msg;
					radCoaOut.style.color = 'var(--error-color-high,#b91c1c)';
					npNotify(msg, 'error');
				});
			}
		}, _('Send CoA'));

		tabPanes.network.appendChild(E('h3', { 'style': 'margin-top:20px' }, _('RADIUS Diagnostics & Live CoA')));
		tabPanes.network.appendChild(E('div', { 'class': 'cbi-section-node' }, [
			cbiRow(_('Test RADIUS Login'), _('Sends a signed RFC 2865 Access-Request (with Message-Authenticator) using the server, port, secret, and NAS-ID fields above.'), E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;align-items:center' }, [radTestUser, radTestPass, radTestBtn, radTestOut])),
			cbiRow(_('Live CoA Re-Rate (RFC 5176)'), _('Updates speed/quota of an active session without disconnecting. Enter 0 to clear a limit; leave blank to keep unchanged. Remote server modules, SQL drivers, and dictionaries cannot be inspected remotely; missing reply attributes are reported as observable behavior.'), E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;align-items:center' }, [radCoaUser, radCoaDown, radCoaUp, radCoaQuota, radCoaBtn, radCoaOut]))
		]));

		var restoreInput = E('input', { 'type': 'file', 'accept': '.tar.gz,.tgz,application/gzip' });
		var backupBtn = E('button', {
			'class': 'cbi-button cbi-button-action',
			'click': function(ev) {
				var btn = ev.currentTarget;
				btn.disabled = true;
				var hdrs = {};
				var tok = getSessionToken();
				if (tok) hdrs['X-LuCI-Session'] = tok;
				fetch(API + '/backup', { headers: hdrs }).then(function(r) {
					if (!r.ok) throw new Error('HTTP ' + r.status);
					return r.blob();
				}).then(function(blob) {
					btn.disabled = false;
					var a = document.createElement('a');
					a.href = URL.createObjectURL(blob);
					a.download = 'netpilot-backup.tar.gz';
					document.body.appendChild(a);
					a.click();
					document.body.removeChild(a);
					window.setTimeout(function() { URL.revokeObjectURL(a.href); }, 5000);
					npNotify(_('Backup downloaded.'), 'success');
				}).catch(function(err) {
					btn.disabled = false;
					npNotify(friendlyFetchError(err), 'error');
				});
			}
		}, _('Download Backup (.tar.gz)'));
		var restoreBtn = E('button', {
			'class': 'cbi-button cbi-button-apply',
			'click': function(ev) {
				if (!restoreInput.files || !restoreInput.files[0]) {
					npNotify(_('Select a NetPilot .tar.gz backup archive first.'), 'warning');
					return;
				}
				var btn = ev.currentTarget;
				btn.disabled = true;
				var fd = new FormData();
				fd.append('file', restoreInput.files[0]);
				var hdrs = {};
				var tok = getSessionToken();
				if (tok) hdrs['X-LuCI-Session'] = tok;
				fetch(API + '/restore', { method: 'POST', headers: hdrs, body: fd }).then(function(r) {
					return r.json().then(function(d) { return { ok: r.ok, d: d }; });
				}).then(function(res) {
					btn.disabled = false;
					if (!res.ok || (res.d && res.d.error)) {
						npNotify((res.d && res.d.error) || _('Restore failed'), 'error');
						return;
					}
					npNotify(_('Restored ') + ((res.d && res.d.count) || 0) + _(' store file(s).'), 'success', 5000);
					window.setTimeout(function() { refreshView(); }, 500);
				}).catch(function(err) {
					btn.disabled = false;
					npNotify(friendlyFetchError(err), 'error');
				});
			}
		}, _('Restore Backup'));

		tabPanes.network.appendChild(E('h3', { 'style': 'margin-top:20px' }, _('Backup & Restore (/etc/netpilot/data)')));
		tabPanes.network.appendChild(E('div', { 'class': 'cbi-section-node' }, [
			cbiRow(_('Store Archive'), _('Download or restore all NetPilot JSON store files (users, devices, sessions, vouchers, profiles, zones, walled garden) as a .tar.gz archive. Reloads live without restart.'), E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;align-items:center' }, [backupBtn, restoreInput, restoreBtn]))
		]));

		var evCat = E('select', { 'class': 'cbi-input-select', 'style': 'width:130px' }, [
			E('option', { 'value': '' }, _('All categories')),
			E('option', { 'value': 'auth' }, _('Auth')),
			E('option', { 'value': 'radius' }, _('RADIUS')),
			E('option', { 'value': 'coa' }, _('CoA / Disconnect')),
			E('option', { 'value': 'backup' }, _('Backup / Restore'))
		]);
		var evPre = E('pre', { 'style': 'max-height:220px;overflow:auto;background:var(--background-color-low,#f8fafc);border:1px solid var(--border-color-medium,#cbd5e1);border-radius:6px;padding:8px;font-size:12px;margin:8px 0 0;white-space:pre-wrap' }, _('Click "Refresh Events" to load recent in-memory events.'));
		function loadEvents() {
			var q = '/events?limit=60' + (evCat.value ? ('&category=' + encodeURIComponent(evCat.value)) : '');
			apiFetch(q).then(function(res) {
				var rows = (res && res.events) || [];
				if (!rows.length) {
					evPre.textContent = _('No events recorded yet.');
					return;
				}
				evPre.textContent = rows.map(function(e) {
					return '[' + (e.time || '') + '] ' + String(e.level || 'info').toUpperCase() + ' (' + (e.category || '') + ') ' + (e.message || '');
				}).join('\n');
			}).catch(function(err) {
				evPre.textContent = friendlyFetchError(err);
			});
		}
		evCat.addEventListener('change', loadEvents);
		tabPanes.network.appendChild(E('h3', { 'style': 'margin-top:20px' }, _('Recent Events (In-Memory Audit Log)')));
		tabPanes.network.appendChild(E('div', { 'class': 'cbi-section-node' }, [
			E('div', { 'style': 'display:flex;gap:8px;flex-wrap:wrap;align-items:center' }, [
				evCat,
				E('button', { 'class': 'cbi-button cbi-button-action', 'click': loadEvents }, _('Refresh Events')),
				E('button', { 'class': 'cbi-button cbi-button-reset', 'click': function() {
					apiFetch('/events', { method: 'DELETE' }).then(function() {
						evPre.textContent = _('Events cleared.');
						npNotify(_('Event log cleared.'), 'info');
					}).catch(function(err) { npNotify(friendlyFetchError(err), 'error'); });
				} }, _('Clear'))
			]),
			evPre
		]));

		tabPanes.network.appendChild(E('h3', { 'style': 'margin-top:20px' }, _('Listen Interfaces & FreeRADIUS')));
		tabPanes.network.appendChild(E('div', { 'class': 'cbi-section-node' }, [
			cbiRow(_('Listen Interfaces'), _('Interfaces or VLANs where Captive Portal & traffic shaping are active (default: br-lan).'), ifWrap),
			E('div', { 'class': 'cbi-page-actions' }, [
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': function(ev) {
						var chosen = devSelect.getValue();
						if (!Array.isArray(chosen)) chosen = chosen ? [chosen] : ['br-lan'];
						runAction(ev.currentTarget, apiFetch('/interfaces', { method: 'PUT', body: JSON.stringify({ selected: chosen }) }), {
							notify: _('Interfaces updated: ') + chosen.join(', ')
						});
					}
				}, _('Save Interfaces'))
			]),
			E('div', {
				'class': 'alert-message error',
				'style': 'margin-bottom:10px;border-left:4px solid var(--error-color-high,#d00000)'
			}, [
				E('strong', {}, _('Service Conflict Warning: ')),
				_('If SQM (luci-app-sqm / sqm-scripts) or UPnP (luci-app-upnp / miniupnpd-nftables) is active, it may conflict with NetPilot bandwidth shaping, captive portal isolation, or per-client VPN routing.'),
				activeConflicts.length
					? (' ' + _('Currently active: ') + activeConflicts.map(function(c) { return c.service + (c.detail ? ' (' + c.detail + ')' : ''); }).join(', ') + '.')
					: ''
			]),
			missingRadiusMods.length ? E('div', { 'class': 'alert-message warning', 'style': 'margin-bottom:10px' }, [
				E('strong', {}, _('FreeRADIUS is installed, but required module packages are missing (radiusd may fail to start): ')),
				missingRadiusMods.map(function(d) { return d.name; }).join(', '),
				'. ',
				_('Install them manually if you run FreeRADIUS locally, or preview changes with netpilot-radius-bridge wizard.')
			]) : '',
			cbiRow(_('FreeRADIUS & Dependencies'), (function() {
				var items = [
					_('Install only the packages needed for each feature — '),
					_('Core: '), pkgLink('freeradius3', pkgPath), ', ',
					_('Users: '), pkgLink('freeradius3-mod-files', pkgPath), ', ',
					_('PAP: '), pkgLink('freeradius3-mod-pap', pkgPath), ', ',
					_('CHAP: '), pkgLink('freeradius3-mod-chap', pkgPath), ', ',
					_('MS-CHAP: '), pkgLink('freeradius3-mod-mschap', pkgPath), ', ',
					_('Expiry: '), pkgLink('freeradius3-mod-expiration', pkgPath), ', ',
					_('Acct Log: '), pkgLink('freeradius3-mod-detail', pkgPath), ', ',
					_('CoA/Acct CLI: '), pkgLink('freeradius3-utils', pkgPath), ', '
				];
				if (wizard.openwrt_major !== '22') {
					items.push(_('TLS: '), pkgLink('libopenssl-legacy', pkgPath), ', ');
				}
				items.push(_('Shaping: '), pkgLink('tc-tiny', pkgPath));
				return items;
			})(), wizList),
			E('div', { 'class': 'cbi-page-actions' }, [
				E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': function(ev) {
						var b = ev.currentTarget;
						b.disabled = true;
						apiFetch('/radius/outbox').then(function(st) {
							b.disabled = false;
							var msg = _('Outbox: pending=') + (st.pending_count || 0) + '/' + (st.max_events || 512) +
								_(' acked=') + (st.total_acked || 0) + _(' retries=') + (st.total_retries || 0) +
								_(' overflow=') + (st.overflow_count || 0) + (st.last_error ? (' | ' + st.last_error) : '');
							npNotify(msg, st.overflow_count > 0 ? 'warning' : 'info', 8000);
						}).catch(function(err) {
							b.disabled = false;
							npNotify(friendlyFetchError(err), 'error');
						});
					}
				}, _('Check Accounting Outbox')),
				E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': function() {
						npNotify(_('NetPilot is a RADIUS Client / NAS and never edits /etc/freeradius3 or restarts radiusd automatically. To preview a local provisioning plan (read-only until approved), run via SSH: netpilot-radius-bridge wizard -dir /etc/freeradius3 -backend files'), 'info', 9000);
					}
				}, _('FreeRADIUS Provisioning Info'))
			])
		]));
		};

		// --- TAB 5 BUILDER (Lazy): Certificates & ACME ---
		tabBuilders.certs = function() {
		var certSummary = certStatus.present
			? _('Active: ') + (certStatus.subject || '-') + _(' (Issuer: ') + (certStatus.issuer || '-') + _(', Expires: ') + (certStatus.not_after || '-') + ')'
			: _('No certificate installed. Captive portal runs on HTTP (:' + _npHttpPort + ') until a certificate is added.');

		var acmeProv = E('select', { 'id': 'acme_prov', 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'cloudflare' }, 'Cloudflare (DNS-01)'),
			E('option', { 'value': 'arvancloud' }, 'ArvanCloud (DNS-01)'),
			E('option', { 'value': 'route53' }, 'AWS Route53 (DNS-01)'),
			E('option', { 'value': 'digitalocean' }, 'DigitalOcean (DNS-01)'),
			E('option', { 'value': 'duckdns' }, 'DuckDNS (DNS-01)'),
			E('option', { 'value': 'http' }, 'Standalone HTTP-01')
		]);
		var acmeDom = E('input', { 'id': 'acme_dom', 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'portal.example.com' });
		var acmeEmail = E('input', { 'id': 'acme_email', 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'admin@example.com' });
		var acmeToken = E('input', { 'id': 'acme_token', 'type': 'password', 'class': 'cbi-input-text', 'placeholder': 'API Token / Secret Key' });
		var acmeZone = E('input', { 'id': 'acme_zone', 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'Optional Zone ID / AWS Access Key' });

		var customCert = E('textarea', { 'id': 'custom_cert', 'class': 'cbi-input-textarea', 'rows': '5', 'style': 'width:100%;max-width:520px', 'placeholder': '-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----' });
		var customKey = E('textarea', { 'id': 'custom_key', 'class': 'cbi-input-textarea', 'rows': '5', 'style': 'width:100%;max-width:520px', 'placeholder': '-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----' });

		tabPanes.certs.appendChild(E('h3', {}, _('ACME Auto-Certificate (Cloudflare, ArvanCloud & CDNs)')));
		tabPanes.certs.appendChild(E('div', { 'class': 'cbi-section-node' }, [
			cbiRow(_('Current Certificate'), _('Active TLS certificate status for HTTPS captive portal (:' + _npTlsPort + ').'), E('span', {}, certSummary)),
			cbiRow(_('ACME Provider'), [
				_('Choose DNS-01 provider (Cloudflare, ArvanCloud, Route53, DigitalOcean, DuckDNS) or HTTP-01. '),
				_('For ACME SSL, install '), pkgLink(acmePkg, pkgPath), '. ',
				_('For DNS APIs, install '), pkgLink(acmeDnsPkg, pkgPath), '.'
			], acmeProv),
			cbiRow(_('Domain Name'), _('FQDN for the captive portal certificate.'), acmeDom),
			cbiRow(_('ACME Email'), _('Email address for Let\'s Encrypt / ACME registration.'), acmeEmail),
			cbiRow(_('API Token / Secret'), _('Provider API token (Cloudflare CF_Token, or ArvanCloud API Key for napi.arvancloud.ir/cdn/4.0).'), acmeToken),
			cbiRow(_('Zone ID / Key ID'), _('Optional Cloudflare Zone ID or AWS Access Key ID.'), acmeZone),
			E('div', { 'class': 'cbi-page-actions' }, [
				E('button', {
					'class': 'cbi-button cbi-button-action',
					'click': function(ev) {
						runAction(ev.currentTarget, apiFetch('/certs/acme', {
							method: 'POST',
							timeout: 60000,
							body: JSON.stringify({
								provider: acmeProv.value,
								domain: acmeDom.value,
								email: acmeEmail.value,
								api_token: acmeToken.value,
								zone_id: acmeZone.value
							})
						}), {
							notify: _('Certificate issued and installed!'),
							reload: true
						});
					}
				}, _('Issue / Renew ACME Certificate'))
			])
		]));

		tabPanes.certs.appendChild(E('h3', { 'style': 'margin-top:20px' }, _('Custom / Manual Certificate')));
		tabPanes.certs.appendChild(E('div', { 'class': 'cbi-section-node' }, [
			cbiRow(_('Certificate (PEM)'), _('Paste fullchain PEM certificate.'), customCert),
			cbiRow(_('Private Key (PEM)'), _('Paste matching PEM private key.'), customKey),
			E('div', { 'class': 'cbi-page-actions' }, [
				E('button', {
					'class': 'cbi-button cbi-button-apply',
					'click': function(ev) {
						runAction(ev.currentTarget, apiFetch('/certs', {
							method: 'POST',
							body: JSON.stringify({ cert_pem: customCert.value, key_pem: customKey.value })
						}), {
							notify: _('Custom certificate saved and applied!'),
							reload: true
						});
					}
				}, _('Save & Apply Certificate'))
			])
		]));
		};

		ensureTabBuilt(_npActiveTab);
		return root;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
