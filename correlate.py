#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
correlate.py v1.0 - korelasi lintas server hasil assess.sh (offline, dijalankan di Kali/laptop analis)

Membaca SEMUA laporan assess (*.txt hasil bundle, atau *.tar.gz-nya) lalu memetakan:
  vhost reverse proxy (WS) -> IP:port backend -> server yang di-scan -> aplikasi -> context-path
  -> actuator / konsol / management port
dan memberi severity dengan aturan: paparan PUBLIK ke backend sensitif = paling tinggi.

Pakai:
  python3 correlate.py [-o FOLDER_OUTPUT] [--max-age-days 14] laporan1.txt laporan2.tar.gz folder/ ...
  (folder dibaca rekursif: semua assess-*.txt kecuali *-trivy.txt; per host dipakai laporan TERBARU)

Hasil (di FOLDER_OUTPUT, default ./korelasi-<waktu>):
  korelasi.md    laporan siap baca (temuan urut severity, rekomendasi per level: vhost / aplikasi / host)
  korelasi.csv   baris yang sama untuk diolah di spreadsheet / tracker
  peta.csv       semua mapping WS -> backend lengkap (termasuk yang aman)

Kompatibel dengan laporan assess v4.8 / v4.9 (dibaca dari web_proxy_analysis.txt, label akses lama bisa keliru
untuk <If>, <Proxy> Order/Allow dan Include ACL - ditandai) dan v5.0 (raw/web_proxy_map.tsv, raw/app_contexts.tsv).
Hanya membaca file; tidak ada koneksi jaringan.
"""
from __future__ import print_function
import sys, os, re, io, csv, glob, tarfile, argparse, collections, datetime

SEV_ORDER = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
MGMT_RX = ('<LocationMatch "(?i)/(actuator|heapdump|threaddump|jolokia|h2-console|swagger-ui|swagger-resources|v[23]/api-docs|'
           'manager|host-manager|jmx-console|web-console|invoker|web-inf|meta-inf)(/|;|\\.|$)"> Require all denied </LocationMatch>')
PP_RX = '<LocationMatch "(;[^/]*/|\\.\\.;)"> Require all denied </LocationMatch>'


# ----------------------------------------------------------------------------- baca laporan
def read_text(path):
    if path.endswith(('.tar.gz', '.tgz')):
        with tarfile.open(path, 'r:gz') as tf:
            for m in tf.getmembers():
                b = os.path.basename(m.name)
                if m.isfile() and b.startswith('assess-') and b.endswith('.txt'):
                    return tf.extractfile(m).read().decode('utf-8', 'replace')
        return ''
    return io.open(path, encoding='utf-8', errors='replace').read()


def sections(txt):
    txt = re.sub(r'\n===== END =====\s*$', '\n', txt.replace('\r', ''))
    out = {}
    parts = re.split(r'^===== FILE: (.+?) =====$', txt, flags=re.M)
    for i in range(1, len(parts) - 1, 2):
        out[parts[i].strip()] = parts[i + 1].strip('\n')
    return out


def parse_report(path):
    t = read_text(path)
    if '===== FILE: summary.txt =====' not in t:
        return None
    S = sections(t)
    summ = S.get('summary.txt', '')
    g = lambda k: (re.search(r'^%s\s*:\s*(.*)$' % k, summ, re.M) or [None, ''])[1].strip()
    r = {'path': path, 'S': S, 'host': g('Host'), 'time': g('Waktu')[:19], 'ver': (re.search(r'v([\d.]+)', g('assess.sh')) or [0, '?'])[1],
         'ips': set(x for x in g('IP').split() if re.match(r'^[\d.]+$', x) or ':' in x)}
    try:
        r['dt'] = datetime.datetime.strptime(r['time'], '%Y-%m-%d %H:%M:%S')
    except ValueError:
        r['dt'] = None
    # proses & port
    procs = {}
    for l in S.get('raw/processes.txt', '').split('\n'):
        m = re.match(r'^\S+\s+(\d+)\s+\d+\s+.{24}\s+\d+\s+(.*)$', l)
        if m:
            procs[m.group(1)] = m.group(2)
    r['procs'] = procs
    listen = {}                      # port -> [(addr, proc, pid)]
    for l in S.get('raw/listening.txt', '').split('\n'):
        if 'LISTEN' not in l and not l.startswith('udp'):
            continue
        if not l.startswith('tcp'):
            continue
        m = re.search(r'\s(\S+):(\d+)\s+\S+:\S+\s+users:\(\("([^"]+)",pid=(\d+)', l)
        if m:
            listen.setdefault(m.group(2), []).append((m.group(1), m.group(3), m.group(4)))
    r['listen'] = listen
    # aplikasi (running_apps)
    apps = {}
    for blk in re.split(r'\n(?=\[\d+\] PID )', S.get('raw/running_apps.txt', '')):
        m = re.match(r'\[\d+\] PID (\d+)\s+tipe=(\S+)', blk)
        if not m:
            continue
        a = {'pid': m.group(1), 'kind': m.group(2)}
        for k, f in (('app', 'aplikasi'), ('ports', r'port \(listen\)'), ('user', 'user')):
            mm = re.search(r'^\s+%s\s*:\s*(.*)$' % f, blk, re.M)
            a[k] = mm.group(1).strip() if mm else ''
        first = (a['app'].split() or [''])[0].strip('()[],;')
        a['label'] = re.sub(r'\.(jar|war)$', '', os.path.basename(first.rstrip('/'))) or a['kind']
        apps[a['pid']] = a
    r['apps'] = apps
    # konteks aplikasi
    ctx = {}
    tsv = S.get('raw/app_contexts.tsv', '')
    if tsv:
        rows = list(csv.DictReader(io.StringIO(tsv), delimiter='\t'))
        for row in rows:
            ctx[row.get('pid', '')] = row
    r['ctx'] = ctx
    libs = collections.defaultdict(set)
    lc = S.get('libraries.csv', '')
    if lc:
        for row in csv.DictReader(io.StringIO(lc)):
            libs[row.get('label', '')].add(row.get('artifact_id', ''))
    r['libs'] = libs
    # findings
    fnd = []
    fc = S.get('findings.csv', '')
    if fc:
        for row in csv.DictReader(io.StringIO(fc)):
            fnd.append(row)
    r['find'] = fnd
    # firewall per port
    fw = {}
    for l in S.get('raw/firewall_analysis.txt', '').split('\n'):
        m = re.match(r'^tcp\s+(\d+)\s+\S+\s+\S+\s+(.*)$', l)
        if m:
            fw.setdefault(m.group(1), m.group(2).strip())
    r['fw'] = fw
    # peta proxy
    maps = []
    tsvm = S.get('raw/web_proxy_map.tsv', '')
    if tsvm:
        for row in csv.DictReader(io.StringIO(tsvm), delimiter='\t'):
            if not row.get('class'):
                continue
            row['src'] = 'v5'
            maps.append(row)
    else:
        res = {}
        wa = S.get('raw/web_proxy_analysis.txt', '')
        for l in wa.split('\n'):
            m = re.match(r'^\s+(\S+) -> (\S+)$', l)
            if m:
                res[m.group(1).lower()] = m.group(2)
        for l in wa.split('\n'):
            p = [x.strip() for x in l.split(' | ')]
            if len(p) != 7 or p[0] == 'instance' or not re.match(r'^[a-z0-9+]+://', p[4]):
                continue
            mm = re.match(r'^([a-z0-9+]+)://([^/:]+)(?::(\d+))?(/.*)?$', p[4], re.I)
            if not mm:
                continue
            sch = mm.group(1).lower()
            port = mm.group(3) or {'http': '80', 'https': '443', 'ajp': '8009'}.get(sch, '')
            acc = 'public' if p[5].startswith('PUBLIK') else ('denied' if p[5].startswith('DITOLAK') else 'restricted')
            row = {'instance': p[0], 'vhost': p[1], 'kind': p[2].split()[0], 'front': p[3], 'backend': p[4],
                   'backend_host': mm.group(2), 'backend_ip': res.get(mm.group(2).lower(), mm.group(2)), 'backend_port': port,
                   'backend_path': mm.group(4) or '', 'access': acc, 'access_detail': p[5], 'config': p[6],
                   'mgmt_block': '?', 'pathparam_block': '?', 'reach': '-', 'src': 'v4'}
            row['class'] = classify(row)
            maps.append(row)
    r['maps'] = maps
    r['is_ws'] = bool(maps)
    return r


def classify(row):
    f, k, bp = row['front'], row['kind'], (row['backend_path'] or '').split('?')[0].split('$')[0]
    if k in ('ppm', 'rw'):
        return 'root' if re.match(r'^\^?/\(\.[*+]\)', f) else 'regex'
    if k == 'exact':
        return 'exact'
    if f in ('', '/') or bp in ('', '/'):
        return 'root'
    segs = [s for s in bp.split('/') if s]
    if len(segs) == 1 and (bp.endswith('/') or f.endswith('/') or re.match(r'^[a-z0-9._-]+$', segs[0])):
        return 'ctx'
    return 'prefix'


# ----------------------------------------------------------------------------- info aplikasi backend
def ctx_from_cmd(cmd):
    m = re.search(r'(?:-D|--)server\.(?:servlet\.)?context-path=(\S+)', cmd or '')
    return m.group(1) if m else ''


def app_info(rep, pid, label):
    a = {'label': label, 'kind': '?', 'context': '', 'act': '?', 'expose': '', 'sens': '', 'mport': '', 'mgmt_addr': ''}
    ra = rep['apps'].get(pid)
    if ra:
        a['kind'] = ra['kind']
        a['label'] = ra['label']
    c = rep['ctx'].get(pid)
    if c:
        nv = lambda v: '' if v in (None, '-', '?') else v      # '-' = kosong di app_contexts.tsv
        a.update({'kind': c.get('kind', a['kind']), 'label': c.get('label', a['label']), 'context': nv(c.get('context', '')),
                  'act': c.get('actuator_lib', '?') or '?', 'expose': nv(c.get('exposure', '')), 'sens': nv(c.get('sensitive_exposed', '')),
                  'mport': nv(c.get('mgmt_port', '')), 'mgmt_addr': nv(c.get('mgmt_addr', ''))})
        if a['act'] == 'tidak':
            a['sens'], a['expose'] = '', ''
        return a
    cmd = rep['procs'].get(pid, '')
    a['context'] = ctx_from_cmd(cmd)
    if not a['context']:
        cfg = rep['S'].get('raw/config_%s.txt' % re.sub(r'[^A-Za-z0-9._-]', '_', a['label']), '')
        m = re.findall(r'^\s*server\.(?:servlet\.)?context-path\s*[=:]\s*(\S+)', cfg, re.M)
        if m:
            v = m[-1]
            mm = re.match(r'^\$\{[^:}]+:([^}]*)\}$', v)
            a['context'] = mm.group(1) if mm else v
    if a['kind'] == 'wildfly':
        ds = rep['S'].get('raw/wildfly_%s_deploy_status.txt' % a['label'], '')
        a['context'] = ','.join(sorted(set(re.findall(r"Registered web context: '([^']*)'", ds))))
    libs = set()
    for lab, s in rep['libs'].items():
        if lab == a['label'] or lab.startswith(a['label'] + '/'):
            libs |= s
    if libs:
        a['act'] = 'ya' if 'spring-boot-actuator' in libs else 'tidak'
    for f in rep['find']:
        if f.get('check_id', '').startswith(('SB-ACT-01', 'SB-ACT-03', 'SB-ACT-04', 'SB-ACT-06')) and a['label'] in f.get('evidence', ''):
            a['sens'] = (a['sens'] + ' ' + f['check_id']).strip()
    return a


def mgmt_findings(rep):
    ids = ('WF-MGMT-01', 'WF-LEGACY-01', 'TC-MGR-01', 'TC-AJP-01', 'TC-AJP-02', 'WF-AJP-01', 'SB-ACT-07', 'JAVA-JMX-01',
           'JAVA-JMX-02', 'JAVA-JOLOKIA-01', 'JAVA-JOLOKIA-02', 'JAVA-DEBUG-01', 'JAVA-HPROF-01', 'JAVA-HPROF-02', 'SB-ACT-01',
           'SB-ACT-03', 'SB-ACT-04', 'SB-ACT-06')
    return [f for f in rep['find'] if f.get('check_id') in ids]


# ----------------------------------------------------------------------------- rekomendasi (lengkap per baris)
def rec_vhost(m, ws):
    vh, fr, be = m['vhost'], m['front'], m['backend']
    cls = m['class']
    t = []
    if cls == 'root':
        t.append('[Vhost WS %s] Di vhost %s ganti ProxyPass %s %s dengan allowlist endpoint yang dipakai partner: '
                 'ProxyPassMatch "^/(<path1>|<path2>)$" "%s$1" dan <Location "/"> Require all denied </Location> untuk sisanya; '
                 'ambil daftar path dari log: awk \'{print $7}\' <access_log %s> | cut -d? -f1 | sort | uniq -c | sort -rn | head -50.'
                 % (ws, vh, fr, be, be.rstrip('/') + '/', vh))
    elif cls in ('ctx', 'prefix'):
        t.append('[Vhost WS %s] Di vhost %s persempit ProxyPass %s menjadi endpoint yang dipakai: ProxyPassMatch "^%s(<endpoint1>|<endpoint2>)$" '
                 '"%s$1" dan <Location "%s"> Require all denied </Location> untuk sisanya.'
                 % (ws, vh, fr, fr.rstrip('/') + '/', be.rstrip('/') + '/', fr.rstrip('/') + '/'))
    if m.get('mgmt_block') != 'ya':
        t.append('Sebagai section terakhir di dalam <VirtualHost> %s tambahkan %s.' % (vh, MGMT_RX))
    if m.get('pathparam_block') != 'ya':
        t.append('Tambahkan juga %s.' % PP_RX)
    t.append('Lalu apachectl -t && apachectl graceful.')
    return ' '.join(t)


def rec_app(a):
    if a is None:
        return ('[Aplikasi] Jalankan assess.sh v5.0 di backend ini. Sementara itu: hapus webapp manager/host-manager/examples/ROOT bawaan '
                '(Tomcat), undeploy jmx-console/web-console/invoker (JBoss), dan untuk Spring Boot set management.endpoints.web.exposure.include=health '
                'serta management.endpoint.heapdump.access=none (SB>=3.4) atau .enabled=false.')
    if a['kind'] == 'springboot' or a['act'] == 'ya':
        return ('[Aplikasi %s] Set management.endpoints.web.exposure.include=health, management.endpoint.heapdump.access=none (SB>=3.4) / '
                'management.endpoint.heapdump.enabled=false, management.endpoint.env.access=none; bila actuator perlu dipantau: '
                'management.server.port=<port lain> + management.server.address=127.0.0.1. Cek juga override di env '
                '(MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE) dan argumen start.' % a['label'])
    if a['kind'] == 'wildfly':
        return ('[Aplikasi %s] Pastikan hanya WAR yang dibutuhkan ter-deploy; hapus welcome-content (<location name="/" handler="welcome-content"/>); '
                'undeploy konsol JBoss lama bila ada.' % a['label'])
    if a['kind'] == 'tomcat':
        return '[Aplikasi %s] Hapus webapps manager, host-manager, examples, docs dan ROOT bawaan.' % a['label']
    return '[Aplikasi %s] Pastikan aplikasi tidak menyediakan endpoint diagnostik/admin tanpa autentikasi di path yang dipublikasikan.' % a['label']


def rec_host(m, ws_ip):
    p = m['backend_port']
    t = ('[Host backend %s] Batasi port %s dengan nftables hanya dari IP WS %s: tcp dport %s ip saddr { %s } ct state new accept, lalu drop.'
         % (m['backend_ip'], p, ws_ip, p, ws_ip))
    if m['backend'].startswith('ajp'):
        t += (' Connector AJP: set secret="<acak>" (Tomcat server.xml / WildFly ajp-listener) dan samakan di WS (ProxyPass ... secret=<acak>), '
              'address="<IP internal>".')
    return t


# ----------------------------------------------------------------------------- korelasi
def main():
    ap = argparse.ArgumentParser(description='Korelasi lintas server hasil assess.sh')
    ap.add_argument('inputs', nargs='+')
    ap.add_argument('-o', '--out', default='')
    ap.add_argument('--max-age-days', type=int, default=14)
    a = ap.parse_args()
    files = []
    for x in a.inputs:
        if os.path.isdir(x):
            for f in glob.glob(os.path.join(x, '**', 'assess-*'), recursive=True):
                if f.endswith(('.txt', '.tar.gz')) and '-trivy' not in f and 'BACA' not in f:
                    files.append(f)
        else:
            files.append(x)
    reps = {}
    for f in sorted(set(files)):
        try:
            r = parse_report(f)
        except Exception as e:
            print('lewati %s: %s' % (f, e), file=sys.stderr)
            continue
        if not r or not r['host']:
            continue
        old = reps.get(r['host'])
        if old is None or (r['dt'] and old['dt'] and r['dt'] > old['dt']):
            reps[r['host']] = r
    if not reps:
        print('Tidak ada laporan assess yang terbaca.', file=sys.stderr)
        return 1
    ip2host = {}
    for h, r in sorted(reps.items(), key=lambda kv: kv[1]['dt'] or datetime.datetime.min):
        for ip in r['ips']:
            ip2host[ip] = h                  # IP dipakai beberapa host (rename/migrasi): ambil scan terbaru
    now = max(r['dt'] for r in reps.values() if r['dt']) if any(r['dt'] for r in reps.values()) else datetime.datetime.now()
    out = a.out or 'korelasi-%s' % datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
    if not os.path.isdir(out):
        os.makedirs(out)

    rows, peta, unscanned, stale = [], [], collections.OrderedDict(), []
    for h, r in sorted(reps.items()):
        if r['dt'] and (now - r['dt']).days > a.max_age_days:
            stale.append('%s (scan %s, v%s)' % (h, r['time'], r['ver']))
    for wsh, ws in sorted(reps.items()):
        if not ws['is_ws']:
            continue
        ws_ip = ' '.join(sorted(ws['ips'])) or wsh
        temp_acl = [f for f in ws['find'] if f.get('check_id') == 'WEB-ACL-01']
        for m in ws['maps']:
            bip = m.get('backend_ip') or m.get('backend_host')
            bport = m.get('backend_port', '')
            bh = ip2host.get(bip)
            if bip in ('127.0.0.1', 'localhost', '::1'):
                bh = wsh
            be = reps.get(bh) if bh else None
            st = {'scanned': 'ya' if be else 'tidak', 'listen': '?', 'app': None, 'fw': '?'}
            if be:
                lst = be['listen'].get(bport, [])
                st['listen'] = 'ya' if lst else 'TIDAK'
                st['fw'] = be['fw'].get(bport, '?')
                if lst:
                    pid = lst[0][2]
                    st['app'] = app_info(be, pid, lst[0][1])
            elif bip not in ('127.0.0.1',):
                unscanned.setdefault(bip, []).append('%s %s%s' % (wsh, m['vhost'], m['front']))
            app = st['app']
            pub = m['access'] == 'public'
            cls = m.get('class') or 'prefix'
            wide = cls in ('root', 'ctx', 'prefix')
            sev, why = 'INFO', []
            what = {'root': 'seluruh akar backend', 'ctx': 'seluruh context/folder', 'prefix': 'sub-path (prefix)'}.get(cls, 'endpoint ' + cls)
            if be and st['listen'] == 'TIDAK':
                sev = 'MEDIUM' if pub else 'LOW'
                why.append('port backend %s tidak listen di %s (mapping basi / service pindah)' % (bport, bh))
            elif pub and wide and app and app['act'] != 'tidak' and (app['sens'] or ('*' in (app['expose'] or ''))):
                sev = 'CRITICAL'
                why.append('%s publik dan backend punya actuator sensitif ter-expose (%s)' % (what, app['sens'] or app['expose']))
            elif pub and cls == 'root' and (not be or not app or app['kind'] in ('wildfly', 'tomcat', '?', 'java')):
                sev = 'HIGH'
                why.append('seluruh akar backend publik; ' + ('backend belum di-scan' if not be else 'app server: %s' % app['kind']))
            elif pub and wide and not be:
                sev = 'HIGH'
                why.append('%s publik ke backend yang belum di-scan (isi tidak diketahui)' % what)
            elif pub and wide and app and app['kind'] in ('wildfly', 'tomcat') and m.get('pathparam_block') != 'ya':
                sev = 'HIGH'
                why.append('%s publik ke app server %s; tanpa blok ..;/ request bisa keluar ke context/konsol lain di server yang sama' % (what, app['kind']))
            elif pub and wide and app and app['act'] == 'ya':
                sev = 'HIGH' if m.get('mgmt_block') != 'ya' else 'MEDIUM'
                why.append('%s publik dan aplikasi membawa actuator (exposure: %s)' % (what, app['expose'] or '?'))
            elif pub and wide:
                sev = 'MEDIUM'
                why.append('%s publik; aplikasi %s (%s) tanpa library actuator' % (what, app['label'] if app else '?', app['kind'] if app else '?'))
            elif pub:
                sev = 'LOW'
                why.append('endpoint %s publik' % cls)
            elif m['access'] in ('restricted', 'denied'):
                sev = 'LOW' if wide else 'INFO'
                why.append('dibatasi (%s)' % (m.get('access_detail') or '')[:80])
            if pub and wide and m.get('mgmt_block') == 'tidak':
                why.append('vhost tidak memblok path actuator/manager')
            if pub and wide and m.get('pathparam_block') == 'tidak':
                why.append('vhost tidak menolak ..;/')
            if m.get('src') == 'v4':
                why.append('[peta v%s]' % ws['ver'])
            rec = ' '.join([rec_vhost(m, wsh) if (pub and wide) else '',
                            rec_app(app) if (pub and wide) else '',
                            rec_host(m, ws_ip) if (pub or m['backend'].startswith('ajp')) else '']).strip()
            line = {
                'severity': sev, 'ws': wsh, 'ws_scan': ws['time'], 'vhost': m['vhost'], 'front': m['front'], 'akses': m['access'],
                'kelas': cls, 'backend': m['backend'], 'server_backend': bh or '(belum di-scan)', 'backend_scan': be['time'] if be else '-',
                'port_listen': st['listen'], 'firewall_backend': st['fw'], 'aplikasi': (app['label'] if app else '-'),
                'jenis': (app['kind'] if app else '-'), 'context': (app['context'] if app else '-'),
                'actuator': (app['act'] if app else '?'), 'exposure': (app['expose'] if app else '-'),
                'blok_mgmt_vhost': m.get('mgmt_block', '?'), 'blok_..;': m.get('pathparam_block', '?'),
                'alasan': '; '.join(why), 'rekomendasi': rec or '-'}
            peta.append(line)
            if sev != 'INFO':
                rows.append(line)
        for f in ws['find']:
            cid = f.get('check_id', '')
            if cid in ('WEB-PROXY-BYPASS-01', 'WEB-MGMT-LIVE-01', 'WEB-MGMT-LIVE-02', 'IOC-MGMT-01', 'IOC-MGMT-02', 'WEB-BACKEND-DEAD-01'):
                rows.append({'severity': f.get('severity', 'MEDIUM'), 'ws': wsh, 'ws_scan': ws['time'], 'vhost': '-', 'front': '-',
                             'akses': '-', 'kelas': '-', 'backend': '-', 'server_backend': '-', 'backend_scan': '-', 'port_listen': '-',
                             'firewall_backend': '-', 'aplikasi': '-', 'jenis': '-', 'context': '-', 'actuator': '-', 'exposure': '-',
                             'blok_mgmt_vhost': '-', 'blok_..;': '-', 'alasan': '%s %s: %s' % (cid, f.get('title', ''), f.get('evidence', '')[:350]),
                             'rekomendasi': '[Vhost WS %s] %s' % (wsh, f.get('recommendation', ''))})
        for f in temp_acl:
            rows.append({'severity': 'MEDIUM', 'ws': wsh, 'ws_scan': ws['time'], 'vhost': '-', 'front': '-', 'akses': '-', 'kelas': '-',
                         'backend': '-', 'server_backend': '-', 'backend_scan': '-', 'port_listen': '-', 'firewall_backend': '-',
                         'aplikasi': '-', 'jenis': '-', 'context': '-', 'actuator': '-', 'exposure': '-', 'blok_mgmt_vhost': '-',
                         'blok_..;': '-', 'alasan': 'IP sementara (pentest/uji/vendor) di whitelist: ' + f.get('evidence', '')[:300],
                         'rekomendasi': '[Vhost WS %s] Hapus baris Require ip / Include file ACL sementara tersebut, lalu apachectl -t && apachectl graceful. '
                                        'Cek: grep -rn "<IP>" /usr/local/apache2/conf.d/ kosong.' % wsh})
    # paparan internal (tidak lewat WS) di server backend
    internal = []
    for h, r in sorted(reps.items()):
        for f in mgmt_findings(r):
            internal.append((f.get('severity', ''), h, f.get('check_id'), f.get('title'), f.get('evidence', '')[:220]))
    internal.sort(key=lambda x: (SEV_ORDER.get(x[0], 9), x[1]))
    rows.sort(key=lambda x: (SEV_ORDER.get(x['severity'], 9), x['ws'], x['vhost'], x['front']))

    cols = ['severity', 'ws', 'vhost', 'front', 'akses', 'kelas', 'backend', 'server_backend', 'port_listen', 'aplikasi', 'jenis',
            'context', 'actuator', 'exposure', 'blok_mgmt_vhost', 'blok_..;', 'alasan', 'rekomendasi', 'ws_scan', 'backend_scan',
            'firewall_backend']
    with io.open(os.path.join(out, 'korelasi.csv'), 'w', encoding='utf-8', newline='') as fo:
        w = csv.DictWriter(fo, fieldnames=cols)
        w.writeheader()
        for x in rows:
            w.writerow(dict((k, x.get(k, '')) for k in cols))
    with io.open(os.path.join(out, 'peta.csv'), 'w', encoding='utf-8', newline='') as fo:
        w = csv.DictWriter(fo, fieldnames=cols)
        w.writeheader()
        for x in peta:
            w.writerow(dict((k, x.get(k, '')) for k in cols))

    def esc(s):
        return ('%s' % s).replace('|', '\\|').replace('\n', ' ')
    cnt = collections.Counter(x['severity'] for x in rows)
    with io.open(os.path.join(out, 'korelasi.md'), 'w', encoding='utf-8') as fo:
        fo.write('# Korelasi reverse proxy -> backend\n\n')
        fo.write('Dibuat %s dari %d laporan assess. Aturan severity: paparan PUBLIK ke backend sensitif paling tinggi.\n\n'
                 % (datetime.datetime.now().strftime('%Y-%m-%d %H:%M'), len(reps)))
        fo.write('Ringkasan: ' + ', '.join('%s %d' % (s, cnt.get(s, 0)) for s in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')) + '\n\n')
        fo.write('## Laporan yang dipakai\n\n| Host | Scan | Versi | IP | Peran |\n|---|---|---|---|---|\n')
        for h, r in sorted(reps.items()):
            fo.write('| %s | %s | v%s | %s | %s |\n' % (h, r['time'], r['ver'], ' '.join(sorted(r['ips'])),
                                                     'WS/proxy (%d mapping)' % len(r['maps']) if r['is_ws'] else 'backend/app'))
        v4 = ['%s (v%s)' % (h, r['ver']) for h, r in sorted(reps.items()) if r['is_ws'] and r['maps'] and r['maps'][0].get('src') == 'v4']
        if v4:
            fo.write('\n**WS dengan peta dari assess v4.x:** %s. Label akses versi lama bisa keliru (Require di dalam <If> dianggap membatasi, '
                     '<Proxy *> Order/Allow tidak dikenali di v4.8, Include ACL berulang tidak diikuti). Ulangi assess v5.0 di WS tersebut.\n' % '; '.join(v4))
        if stale:
            fo.write('\n**Data lebih tua dari %d hari (ulangi scan):** %s\n' % (a.max_age_days, '; '.join(stale)))
        if unscanned:
            fo.write('\n## Backend yang dipetakan WS tapi BELUM di-scan\n\n| IP backend | Dipakai oleh |\n|---|---|\n')
            for ip, l in unscanned.items():
                fo.write('| %s | %s |\n' % (ip, esc('; '.join(sorted(set(l))[:12]))))
        fo.write('\n## Temuan (urut severity)\n\n| No | Severity | WS | Vhost + path | Akses | Kelas | Backend -> server | Aplikasi (context, actuator) | Alasan | Rekomendasi |\n'
                 '|---|---|---|---|---|---|---|---|---|---|\n')
        for i, x in enumerate(rows, 1):
            fo.write('| %d | %s | %s | %s%s | %s | %s | %s -> %s (listen: %s) | %s (%s, ctx=%s, actuator=%s) | %s | %s |\n' % (
                i, x['severity'], esc(x['ws']), esc(x['vhost']), esc(x['front']), x['akses'], x['kelas'], esc(x['backend']),
                esc(x['server_backend']), x['port_listen'], esc(x['aplikasi']), x['jenis'], esc(x['context']), x['actuator'],
                esc(x['alasan']), esc(x['rekomendasi'])))
        if internal:
            fo.write('\n## Paparan internal di server backend (tidak lewat WS)\n\n| Severity | Server | ID | Temuan | Bukti |\n|---|---|---|---|---|\n')
            for s, h, i, t, e in internal:
                fo.write('| %s | %s | %s | %s | %s |\n' % (s, h, i, esc(t), esc(e)))
    print('Laporan: %d host, %d mapping, %d temuan (%s). Output: %s/' % (
        len(reps), len(peta), len(rows), ', '.join('%s %d' % (s, cnt.get(s, 0)) for s in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')), out))
    return 0


if __name__ == '__main__':
    sys.exit(main())
