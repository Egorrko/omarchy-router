"""Local control page for omarchy-router: exceptions, zapret, health and repair.

Runs as the user (systemd --user), listens on 127.0.0.1 only. Every API call needs the per-start
token embedded in the page and a loopback Host header, so another site open in the browser can
neither drive it (custom header → CORS preflight, refused) nor reach it by DNS rebinding.
Privileged steps go through the same sudoers whitelist as the menu.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import subprocess
import threading
import time

import omarchy_router as router
import zapret

PORT = 7377
TOKEN = secrets.token_urlsafe(24)
PAGE = Path(__file__).resolve().parent / 'web.html'
HOSTS = {f'127.0.0.1:{PORT}', f'localhost:{PORT}'}
STATE = router.STATE
LOCK = threading.Lock()   # one writer at a time for exceptions / zapret state
TUNE = {'running': False, 'target': None, 'log': [], 'result': None, 'error': None, 'reason': None}


def is_active(unit):
    return subprocess.run(['systemctl', 'is-active', '-q', unit]).returncode == 0


def sudo_systemctl(*args):
    result = subprocess.run(['sudo', '-n', 'systemctl', *args], text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or f'systemctl {" ".join(args)} не удалось')


def probe(argv, timeout=6):
    started = time.monotonic()
    try:
        result = subprocess.run(argv, text=True, capture_output=True, timeout=timeout + 2)
        ok = result.returncode == 0
        out = result.stdout.strip()
    except subprocess.TimeoutExpired:
        ok, out = False, ''
    return {'ok': ok, 'ms': round((time.monotonic() - started) * 1000), 'detail': out[:80]}


def installed(name):
    return Path(router.UPSTREAMS[name]['core']).exists()


def socks(name):
    """The client's own SOCKS, past the router: is the VPN client itself up?"""
    port = router.UPSTREAMS[name]['port']
    return lambda: probe(['curl', '-s', '-m', '6', '--socks5-hostname', f'127.0.0.1:{port}',
                          'https://ipinfo.io/ip'])


def health():
    """Each layer on its own, so a failure names the layer instead of 'no internet'."""
    curl = ['curl', '-s', '-m', '6']
    direct = str(zapret.CURL_DIRECT)
    checks = {}
    threads = {  # 'direct' goes out as an exception: proves the uplink without the VPN
        'direct': lambda: probe([direct, '-s', '-m', '6', 'https://ipinfo.io/ip']),
        **{name: socks(name) for name in router.UPSTREAMS if installed(name)},
        'vpn': lambda: probe(curl + ['https://ipinfo.io/ip']),
        'discord': lambda: zapret.check(),
        'youtube': zapret.youtube_pages,
        'tailscale': tailscale,
    }
    def work(name, fn):
        checks[name] = fn()
    pool = [threading.Thread(target=work, args=item) for item in threads.items()]
    for t in pool:
        t.start()
    for t in pool:
        t.join()
    discord = checks['discord']
    checks['discord'] = {'ok': all(discord.values()), 'hosts': discord,
                         'detail': f'{sum(discord.values())}/{len(discord)}'}
    youtube = checks['youtube']   # {page: transport or None}
    checks['youtube'] = {'ok': all(youtube.values()), 'hosts': youtube,
                         'detail': ', '.join(f'{k}: {v or "нет"}' for k, v in youtube.items())}
    return checks


def tailscale():
    try:
        out = subprocess.run(['tailscale', 'status', '--json'], text=True, capture_output=True,
                             timeout=5).stdout
        data = json.loads(out)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {'ok': False, 'detail': 'не установлен или не запущен'}
    peers = (data.get('Peer') or {}).values()
    return {'ok': data.get('BackendState') == 'Running',
            'detail': f'{sum(p.get("Online", False) for p in peers)} из {len(peers)} устройств онлайн'}


def status():
    paths = router.load(STATE)
    z = zapret.load(STATE)
    return {
        'guard': is_active(router.GUARD), 'router': is_active(router.ROUTER),
        'upstream': router.load_upstream(STATE),
        'upstreams': [{'id': k, 'name': u['name'], 'port': u['port'], 'installed': installed(k)}
                      for k, u in router.UPSTREAMS.items()],
        'zapret': is_active(zapret.SERVICE),
        'strategy': z['strategy'], 'game_filter': z['game_filter'], 'strategies': zapret.strategies(),
        'youtube': z['youtube'], 'youtube_strategies': zapret.youtube_strategies(),
        'youtube_speed': z.get('youtube_speed'), 'youtube_tuned': z.get('youtube_tuned'),
        'exceptions': [{'path': p, 'name': name(p)} for p in paths],
        'tune': TUNE,
    }


def name(path):
    return Path(path.rstrip('/')).name.replace('*', '')


def processes():
    current = set(router.load(STATE))
    return [{'path': p, 'name': name(p)} for p in router.processes() if p not in current]


def set_exceptions(change):
    with LOCK:
        paths = router.load(STATE)
        router.save(change(paths), STATE)   # sing-box reloads rules.json itself: no blink


def tune_job(target='discord', reason=None):
    try:
        TUNE.update(running=True, target=target, log=[], result=None, error=None, reason=reason)
        with LOCK:
            TUNE['result'] = zapret.tune(STATE, target, progress=TUNE['log'].append)
    except Exception as error:  # surfaced on the page
        TUNE['error'] = str(error)
    finally:
        TUNE['running'] = False


def notify(text):
    subprocess.run(['notify-send', '-a', 'omarchy-router', 'zapret', text], capture_output=True)


def voice_watch(poll=2, window=120, cooldown=600):
    """Self-tuning: follow Discord's log; when the voice socket freezes (two heartbeat timeouts
    within `window` s) and the freeze check confirms it, pick another strategy. Discord resumes
    the call by itself once the new strategy is in place."""
    log = zapret.DISCORD_LOGS / 'renderer_js.log'
    inode, pos, target, timeouts, last_tune = None, 0, None, [], 0.0
    while True:
        time.sleep(poll)
        try:
            st = log.stat()
            if st.st_ino != inode or st.st_size < pos:   # first look, rotation or truncation
                fresh = inode is None
                inode, pos = st.st_ino, (st.st_size if fresh else 0)
            with log.open('rb') as f:
                f.seek(pos)
                chunk = f.read()
                pos = f.tell()
        except OSError:
            continue
        now = time.monotonic()
        for line in chunk.decode(errors='replace').splitlines():
            if m := zapret.VOICE_RE.search(line):
                target = f'{m[1]}:{m[2]}'
            elif 'HEARTBEAT ACK TIMEOUT' in line:
                timeouts.append(now)
        timeouts = [t for t in timeouts if now - t < window]
        if len(timeouts) < 2 or TUNE['running'] or now - last_tune < cooldown:
            continue
        timeouts.clear()
        target = target or next(iter(zapret.voice_hosts(1)), None)  # started mid-call
        if not target:
            continue
        if zapret.voice_check(target):
            continue  # the path is fine: a hiccup, not the DPI
        last_tune = now
        notify(f'Голос Discord замерзает ({target}) — подбираю стратегию')
        tune_job('discord', reason=f'автоподбор: замерзает голос {target}')
        notify_result()


def notify_result():
    if TUNE['error']:
        return notify(f'Ошибка подбора: {TUNE["error"]}')
    for r in TUNE['result']:
        speed = f', {r["speed"] / 1e6:.1f} МБ/с' if 'speed' in r else ''
        notify(f'{"YouTube" if r["target"] == "youtube" else "Discord"}: '
               f'{r["strategy"].removesuffix(".bat")} — {r["ok"]}/{r["of"]}{speed}'
               + ('' if r['ok'] == r['of'] else ' — полностью рабочей стратегии нет'))


def youtube_watch(interval=1800, first=120, giveup=3 * 3600):
    """Self-tuning for YouTube: every `interval` s a light check (YouTube hosts and 3 MB of a
    video); two failures in a row start the YouTube tuner. After a tune that found nothing fully
    working, wait `giveup` s before the next one instead of churning every half hour."""
    time.sleep(first)
    last_bad_tune = -giveup
    while True:
        try:
            if not TUNE['running'] and zapret.active() and works(
                    lambda: probe([str(zapret.CURL_DIRECT), '-s', '-m', '6', 'https://ipinfo.io/ip']), 2):
                failed = []
                for attempt in range(2):
                    result, speed, transport = zapret.youtube_check(size=3_000_000)
                    if all(result.values()):
                        break
                    failed = [k for k, v in result.items() if not v]
                    time.sleep(20)
                else:
                    if time.monotonic() - last_bad_tune >= giveup:
                        why = ('медленно: ' + f'{speed / 1e6:.1f} МБ/с' if failed == ['видео']
                               else 'не открывается ' + ', '.join(failed))
                        notify(f'YouTube напрямую {why} — подбираю стратегию')
                        tune_job('youtube', reason=f'автоподбор: YouTube {why}')
                        notify_result()
                        r = (TUNE['result'] or [{}])[0]
                        if TUNE['error'] or r.get('ok') != r.get('of'):
                            last_bad_tune = time.monotonic()
        except Exception as error:  # a watcher must not die
            print(f'youtube_watch: {error}', flush=True)
        time.sleep(interval)


def netbird_state():
    """'Daemon status: NeedsLogin' and the like, for an error the user can act on."""
    try:
        out = subprocess.run(['netbird', 'status'], text=True, capture_output=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ''
    for line in out.splitlines():
        if line.startswith(('Daemon status:', 'Management:')):
            return line.split(':', 1)[1].strip()
    return ''


def works(fn, tries=3):
    """The VPN may drop a share of connections; one success out of `tries` is enough."""
    for _ in range(tries):
        if fn()['ok']:
            return True
    return False


def set_upstream(name):
    """Swap the SOCKS behind the router without ever leaving the user offline: the new client must
    reach the internet through its own SOCKS first, and if the router then cannot get out through
    it, the previous client comes back. sing-box re-reads its config only on restart: a short
    blink, open connections reconnect through the other client."""
    if name not in router.UPSTREAMS:
        raise ValueError('Неизвестный VPN-клиент')
    client = router.UPSTREAMS[name]['name']
    if not installed(name):
        raise RuntimeError(f'{client} не установлен')
    previous = router.load_upstream(STATE)
    if name == previous:
        return status()
    if name == 'netbird' and not is_active(router.NETBIRD):
        sudo_systemctl('start', router.NETBIRD)
        time.sleep(3)
    if not works(socks(name)):
        why = ''
        if name == 'netbird':
            state = netbird_state()
            why = (' — NetBird не авторизован: выполни `netbird up --management-url <сервер>`'
                   if state in ('NeedsLogin', 'LoginFailed', 'SessionExpired') else
                   f' (`netbird status`: {state})' if state else '') + \
                  '; нужен и выходной узел в сети NetBird'
        raise RuntimeError(f'{client} не выводит в интернет через свой SOCKS{why}. '
                           f'Остаюсь на {router.UPSTREAMS[previous]["name"]}.')
    with LOCK:
        router.save_upstream(name, STATE)
    if not is_active(router.ROUTER):
        return status()
    sudo_systemctl('restart', router.ROUTER)
    time.sleep(3)
    if works(lambda: probe(['curl', '-s', '-m', '6', 'https://ipinfo.io/ip'])):
        return status()
    with LOCK:
        router.save_upstream(previous, STATE)
    sudo_systemctl('restart', router.ROUTER)
    raise RuntimeError(f'Через {client} роутер не вышел в интернет — вернул '
                       f'{router.UPSTREAMS[previous]["name"]}.')


def repair():
    """Restart only what is down, in dependency order, and say what was done."""
    steps = []
    if not is_active(router.GUARD) or not is_active(router.ROUTER):
        sudo_systemctl('start', router.GUARD, router.ROUTER)
        steps.append('Защита и роутер были выключены — запустил')
        time.sleep(3)
    h = health()
    if not h['direct']['ok']:
        steps.append('Нет прямого интернета: проблема у провайдера, Wi-Fi или кабеля — роутер тут ни при чём')
        return {'steps': steps, 'health': h}
    up = router.load_upstream(STATE)
    client = router.UPSTREAMS[up]['name']
    if up == 'netbird' and not is_active(router.NETBIRD):
        sudo_systemctl('start', router.NETBIRD)
        steps.append('Служба NetBird была выключена — запустил')
        time.sleep(5)
        h = health()
    if not h.get(up, {}).get('ok'):
        steps.append('Happ не отвечает на 127.0.0.1:10808: открой Happ и нажми «Подключить» '
                     '(после обновления Happ — см. AGENTS.md про версию 4.3)' if up == 'happ' else
                     'NetBird не отвечает на 127.0.0.1:1080: проверь `netbird status -d` — нужен '
                     '`netbird up` и выходной узел (exit node) в сети NetBird')
    elif not h['vpn']['ok']:
        sudo_systemctl('restart', router.ROUTER)
        steps.append(f'{client} работает, а роутер нет — перезапустил роутер')
        time.sleep(3)
    if not h['discord']['ok']:
        sudo_systemctl('restart', zapret.SERVICE)
        time.sleep(2)
        if all(zapret.check().values()):
            steps.append('Discord не открывался — перезапустил zapret, заработало')
        else:
            steps.append('Discord (сайт или голос) не работает и после перезапуска zapret — '
                         'запусти подбор для Discord')
    if not steps:
        steps.append('Всё работает, чинить нечего')
    return {'steps': steps, 'health': health()}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, body, kind='application/json; charset=utf-8'):
        data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header('Content-Type', kind)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def allowed(self, api=True):
        if self.headers.get('Host') not in HOSTS:
            self.send(403, {'error': 'bad host'})
            return False
        if api and not secrets.compare_digest(self.headers.get('X-Token', ''), TOKEN):
            self.send(403, {'error': 'bad token'})
            return False
        return True

    def do_GET(self):
        if self.path == '/':
            if self.allowed(api=False):
                html = PAGE.read_text().replace('__TOKEN__', TOKEN)
                self.send(200, html.encode(), 'text/html; charset=utf-8')
            return
        if not self.allowed():
            return
        routes = {'/api/status': status, '/api/processes': processes, '/api/health': health}
        if self.path not in routes:
            return self.send(404, {'error': 'not found'})
        self.respond(routes[self.path])

    def do_POST(self):
        if not self.allowed():
            return
        length = int(self.headers.get('Content-Length') or 0)
        body = json.loads(self.rfile.read(length) or b'{}') if length < 65536 else {}
        def add():
            path = router.validate([body['path']])[0]
            set_exceptions(lambda paths: paths + [router.app(path)])
            return status()
        def remove():
            set_exceptions(lambda paths: [p for p in paths if p != body['path']])
            return status()
        def strategy():
            with LOCK:
                zapret.save(STATE, **{k: body[k] for k in ('strategy', 'game_filter', 'youtube')
                                      if k in body})
            sudo_systemctl('restart', zapret.SERVICE)
            return status()
        def zapret_action():
            action = body.get('action')
            if action not in ('start', 'stop', 'restart'):
                raise ValueError('bad action')
            sudo_systemctl(action, zapret.SERVICE)
            return status()
        def protection():
            if body.get('on'):
                sudo_systemctl('start', router.GUARD, router.ROUTER)
            else:
                sudo_systemctl('stop', router.ROUTER, router.GUARD)
            return status()
        def tune():
            target = body.get('target', 'discord')
            if target not in ('discord', 'youtube', 'both'):
                raise ValueError('bad target')
            if not TUNE['running']:
                TUNE['running'] = True
                threading.Thread(target=tune_job, args=(target,), daemon=True).start()
            return status()
        routes = {'/api/exceptions/add': add, '/api/exceptions/remove': remove,
                  '/api/upstream': lambda: set_upstream(body.get('upstream')),
                  '/api/zapret/strategy': strategy, '/api/zapret': zapret_action,
                  '/api/protection': protection, '/api/zapret/tune': tune, '/api/repair': repair}
        if self.path not in routes:
            return self.send(404, {'error': 'not found'})
        self.respond(routes[self.path])

    def respond(self, fn):
        try:
            self.send(200, fn())
        except Exception as error:
            self.send(500, {'error': str(error)})


def main():
    server = ThreadingHTTPServer(('127.0.0.1', PORT), Handler)
    server.daemon_threads = True
    threading.Thread(target=voice_watch, daemon=True).start()
    threading.Thread(target=youtube_watch, daemon=True).start()
    server.serve_forever()


if __name__ == '__main__':
    main()
