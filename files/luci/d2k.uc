// SPDX-FileCopyrightText: 2026 Necronicle
// SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
// D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
// See LICENSE and THIRD_PARTY_NOTICES.md.

const fs = require('fs');

// S99d2k supplies --listen explicitly. Follow the running panel even when
// the config has been edited but the service has not yet been restarted.
function panel_url() {
    const pid = trim(fs.readfile('/opt/d2k/run/d2k-panel.pid', 32) ?? '');
    if (!match(pid, /^[1-9][0-9]{0,8}$/))
        return null;

    const path = '/proc/' + pid;
    const exe = fs.realpath('/opt/sbin/d2kpanel');
    if (!exe || fs.readlink(path + '/exe') != exe)
        return null;

    const args = split(fs.readfile(path + '/cmdline', 4096) ?? '', chr(0));
    const opt = index(args, '--listen');
    if (args[1] != 'serve' || opt < 2)
        return null;

    const bind = match(args[opt + 1] ?? '', /^([0-9.]+|\[[0-9a-fA-F:]+\]):([0-9]{1,5})$/);
    if (!bind || +bind[2] < 1 || +bind[2] > 65535)
        return null;

    const ip = iptoarr(replace(bind[1], /^\[|\]$/g, ''));
    const lan = length(ip) == 4 && (ip[0] == 10 ||
        (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) ||
        (ip[0] == 192 && ip[1] == 168));
    const ula = length(ip) == 16 && (ip[0] & 254) == 252;
    if (!lan && !ula)
        return null;

    const host = ula ? '[' + arrtoip(ip) + ']' : arrtoip(ip);
    return sprintf('http://%s:%d/', host, +bind[2]);
}

return {
    open_panel: function() {
        http.header('Cache-Control', 'no-store');
        http.header('Referrer-Policy', 'no-referrer');
        const url = panel_url();
        if (url)
            return http.redirect(url);

        http.status(503, 'Service Unavailable');
        http.header('Content-Type', 'text/plain; charset=UTF-8');
        http.write('Панель D2K недоступна в локальной сети. Проверьте, запущена ли панель и указан ли адрес LAN в PANEL_LISTEN в /opt/d2k/config.');
    }
};
