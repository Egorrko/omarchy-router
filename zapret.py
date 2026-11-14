"""zapret (nfqws) beside the router: DPI bypass for the exceptions' direct traffic.

The Flowseal strategies (zapret-discord-youtube-linux/*.bat) are winws command lines; they are
translated to nfqws arguments plus the ports to queue. The nftables table is ours, not
zapret-rust's: its queue rule has the `bypass` flag, so a dead or restarting nfqws lets packets
through untouched instead of dropping every new connection (the VPN's own included).
"""
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import subprocess
import threading
import time

HERE = Path(__file__).resolve().parent
STRATEGIES = HERE / 'zapret-discord-youtube-linux'
NFQWS = HERE / 'bin' / 'nfqws'
SERVICE = 'omarchy-zapret.service'
TABLE = 'omarchy-zapret'
QUEUE = 200
MARK = 0x40000000          # nfqws marks what it injects; never queue those again
TAILSCALE = (0x80000, 0xff0000)
GAME_PORTS = '1024-65535'
NO_GAME_PORTS = '12'       # Flowseal's placeholder when the game filter is off
CURL_DIRECT = Path.home() / '.local' / 'bin' / 'curl-direct'
# What "Discord works" means for the tuner: TLS through to these hosts on the direct path.
CHECKS = ['https://discord.com/api/v9/gateway', 'https://gateway.discord.gg',
          'https://cdn.discordapp.com', 'https://media.discordapp.net', 'https://updates.discord.com']
# Voice: the client keeps a WebSocket to wss://c-<dc>-<id>.discord.media on a Cloudflare alt port
# (2053/2083/2087/2096/8443). The DPI lets the TLS handshake through and then freezes the
# connection after ~16 KB: heartbeats go unanswered, Discord reconnects in a loop and voice never
# settles (renderer_js.log: [HEARTBEAT ACK TIMEOUT]). A plain HTTPS check can't see this, so the
# voice check pulls VOICE_REQUESTS small pages (~60 KB) over ONE connection to a live voice host.
DISCORD_LOGS = Path.home() / '.config' / 'discord' / 'logs'
VOICE_RE = re.compile(r'wss://(c-[a-z0-9-]+\.discord\.media):(\d+)/')
VOICE_REQUESTS = 12
VOICE_HOSTS = 2
CONFIRM = 2        # a strategy is chosen only if the full check passes this many times in a row
# YouTube has its own profile in every strategy (TCP 443 + list-google.txt), so it is tuned on its
# own: the running nfqws takes that one profile from the `youtube` strategy and the rest from the
# main one (compose). The check does what Chromium does: QUIC first, TCP as the fallback. On this
# ISP TCP to www.youtube.com and googlevideo freezes on every strategy while QUIC works (2026-11-14).
# A TLS handshake or a tiny reply proves nothing (generate_204 passes, the watch page freezes), so
# the check loads the real watch page and a thumbnail, then downloads a piece of a real video and
# wants YOUTUBE_MIN_SPEED. The link comes from ytlink.py: yt-dlp over curl-direct, see there.
YOUTUBE_VIDEO = 'https://www.youtube.com/watch?v=aqz-KE-bpKQ'  # Big Buck Bunny, Blender's own channel
YOUTUBE_PAGES = {'страница': YOUTUBE_VIDEO,
                 'превью': 'https://i.ytimg.com/vi/aqz-KE-bpKQ/maxresdefault.jpg'}
YOUTUBE_FORMAT = 'bv*[height<=1080][protocol=https]/b[protocol=https]'
YOUTUBE_BYTES = 8_000_000
YOUTUBE_MIN_SPEED = 1_000_000  # B/s: 8 Mbit/s, enough for 1080p
GOOGLE_LIST = 'list-google.txt'


def state_path(state):
    return state.with_name('zapret.json')


def strategies():
    return sorted((p.name for p in STRATEGIES.glob('general*.bat')),
                  key=lambda n: [int(t) if t.isdigit() else t.casefold() for t in re.split(r'(\d+)', n)])


def load(state):
    data = {'strategy': 'general (ALT9).bat', 'game_filter': True}
    path = state_path(state)
    if path.exists():
        data.update(json.loads(path.read_text()))
    if data['strategy'] not in strategies():
        raise ValueError(f'Нет стратегии {data["strategy"]}')
    if data.get('youtube') not in youtube_strategies():
        data['youtube'] = None   # None: YouTube goes by the main strategy's own profile
    return data


def profiles(args):
    out = [[]]
    for arg in args:
        if arg == '--new':
            out.append([])
        else:
            out[-1].append(arg)
    return [p for p in out if p]


def is_google(profile):
    return any(GOOGLE_LIST in arg for arg in profile)


def youtube_strategies():
    """Strategies that have a YouTube profile to borrow (ALT5 has none)."""
    return [n for n in strategies()
            if any(is_google(p) for p in profiles(parse(n, False)[2]))]


def compose(data):
    """(tcp, udp, args) of the main strategy with its YouTube profile taken from `youtube`."""
    tcp, udp, args = parse(data['strategy'], data['game_filter'])
    youtube = data.get('youtube')
    if not youtube or youtube == data['strategy']:
        return tcp, udp, args
    ytcp, yudp, yargs = parse(youtube, data['game_filter'])
    google = next(p for p in profiles(yargs) if is_google(p))
    own = profiles(args)
    at = next((i for i, p in enumerate(own) if is_google(p)), 0)
    own = [p for p in own if not is_google(p)]
    own.insert(at, google)
    joined = []
    for p in own:
        joined += (['--new'] if joined else []) + p
    return merge(tcp + ['443']), udp, joined


def parse(name, game_filter=True):
    """winws command line of a Flowseal .bat → (tcp ports, udp ports, nfqws args)."""
    text = (STRATEGIES / name).read_text(encoding='utf-8', errors='replace').replace('\r', '')
    text = re.sub(r'\^\n', ' ', text)
    line = next(l for l in text.splitlines() if 'winws.exe"' in l)
    games = GAME_PORTS if game_filter else NO_GAME_PORTS
    for var, value in [('%BIN%', 'bin/'), ('%LISTS%', 'lists/'), ('%GameFilterTCP%', games),
                       ('%GameFilterUDP%', games), ('%GameFilter%', games)]:
        line = line.replace(var, value)
    # cmd escapes '!' as '^!' under delayed expansion; nfqws wants the bare '!' (its default fake).
    line = re.sub(r'\^(.)', r'\1', line)
    args = shlex.split(line.split('winws.exe"', 1)[1])
    tcp, udp, rest = [], [], []
    for arg in args:
        if arg.startswith('--wf-tcp='):
            tcp += arg.split('=', 1)[1].split(',')
        elif arg.startswith('--wf-udp='):
            udp += arg.split('=', 1)[1].split(',')
        else:
            rest.append(arg)
    if not rest:
        raise ValueError(f'{name}: не нашёл аргументов winws')
    return merge(tcp), merge(udp), rest


def merge(ports):
    """'80', '1024-65535', '443' → non-overlapping nft set elements (nft refuses overlaps)."""
    spans = []
    for p in ports:
        if not p:
            continue
        a, _, b = p.partition('-')
        spans.append((int(a), int(b or a)))
    out = []
    for a, b in sorted(spans):
        if out and a <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return [str(a) if a == b else f'{a}-{b}' for a, b in out]


def uplink():
    routes = json.loads(subprocess.run(['ip', '-j', 'route', 'show', 'default', 'table', 'main'],
                                       text=True, capture_output=True, check=True).stdout)
    if not routes:
        raise RuntimeError('Нет маршрута по умолчанию в main')
    return routes[0]['dev']


def nft(tcp, udp, iface):
    def rule(proto, ports):
        return (f'        oifname "{iface}" meta mark & {MARK:#x} == 0 '
                f'meta mark & {TAILSCALE[1]:#x} != {TAILSCALE[0]:#x} '
                f'{proto} dport {{ {", ".join(ports)} }} ct original packets 1-6 '
                f'counter queue flags bypass to {QUEUE}\n')
    return (f'destroy table inet {TABLE}\ntable inet {TABLE} {{\n'
            f'    chain post {{\n        type filter hook postrouting priority mangle; policy accept;\n'
            + (rule('tcp', tcp) if tcp else '') + (rule('udp', udp) if udp else '')
            + '    }\n}\n')


def run(state):
    """ExecStart of the service (root): our queue rules, then exec nfqws in the strategy dir."""
    data = load(state)
    tcp, udp, args = compose(data)
    subprocess.run(['nft', '-f', '-'], input=nft(tcp, udp, uplink()), text=True, check=True)
    os.chdir(STRATEGIES)
    print(f'zapret: {data["strategy"]}, YouTube {data["youtube"] or "как у основной"}, '
          f'game filter {"on" if data["game_filter"] else "off"}', flush=True)
    os.execv(NFQWS, [str(NFQWS), f'--qnum={QUEUE}', f'--dpi-desync-fwmark={MARK:#x}', *args])


def voice_hosts(limit=VOICE_HOSTS):
    """Voice servers Discord used lately, newest first, that still resolve ('host:port')."""
    found = []
    for log in ('renderer_js.log', 'renderer_js.old.log'):
        try:
            text = (DISCORD_LOGS / log).read_text(errors='replace')
        except OSError:
            continue
        for host, port in reversed(VOICE_RE.findall(text)):
            target = f'{host}:{port}'
            if target in found or any(f.startswith(host + ':') for f in found):
                continue
            try:
                socket.getaddrinfo(host, int(port), socket.AF_INET, socket.SOCK_STREAM)
            except OSError:
                continue  # voice hosts are short-lived
            found.append(target)
            if len(found) == limit:
                return found
    return found


def voice_check(target, timeout=8):
    """Does a connection to a voice host survive past the DPI's ~16 KB freeze?"""
    args = [str(CURL_DIRECT), '-4', '-s', '-m', str(timeout), '-w', '%{stderr}%{http_code}\n']
    for i in range(VOICE_REQUESTS):
        args += ['-o', '/dev/null', f'https://{target}/?{i}']
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        _, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        _, err = proc.communicate()
    return sum(code not in ('', '000') for code in err.split()) == VOICE_REQUESTS


def tls(urls, timeout=5):
    """Start curl-direct on each URL; exit code 0 means TLS went through on the direct path."""
    return {url: subprocess.Popen([str(CURL_DIRECT), '-s', '-o', '/dev/null', '-m', str(timeout), url],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for url in urls}


def ytdlp_python():
    """The interpreter yt-dlp is installed for (its shebang), so ytlink.py can import it."""
    ytdlp = shutil.which('yt-dlp')
    if not ytdlp:
        raise RuntimeError('нет yt-dlp: sudo pacman -S yt-dlp')
    first = Path(ytdlp).read_text(errors='replace').split('\n', 1)[0]
    return first[2:].strip().split()[0] if first.startswith('#!') else 'python3'


_video = {'url': None, 'expire': 0}


def video_url(timeout=40):
    """A googlevideo link of YOUTUBE_VIDEO for the ISP's IP; cached until shortly before expiry."""
    if _video['url'] and _video['expire'] > time.time() + 600:
        return _video['url']
    try:
        out = subprocess.run([ytdlp_python(), str(HERE / 'ytlink.py'), YOUTUBE_VIDEO, YOUTUBE_FORMAT],
                             text=True, capture_output=True, timeout=timeout).stdout
    except subprocess.TimeoutExpired:
        return None
    url = next((l for l in out.splitlines() if l.startswith('http')), None)
    if url:
        m = re.search(r'[?&/]expire[=/](\d+)', url)
        _video.update(url=url, expire=int(m[1]) if m else time.time() + 3600)
    return url


TRANSPORTS = {'QUIC': '--http3-only', 'TCP': '--http1.1'}


def fetch(url, transport, size=None, timeout=8):
    """Start curl-direct over one transport; .result() → bytes per second, 0 when it failed."""
    args = [str(CURL_DIRECT), '-s', TRANSPORTS[transport], '-o', '/dev/null', '-m', str(timeout),
            '-w', '%{http_code} %{size_download} %{time_total}']
    if size:
        args += ['-r', f'0-{size - 1}']
    proc = subprocess.Popen(args + [url], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

    class Pending:
        @staticmethod
        def result():
            out = proc.communicate()[0].split()
            if len(out) != 3 or out[0] not in ('200', '206') or not int(out[1]):
                return 0
            return int(int(out[1]) / max(float(out[2]), 0.001))

        @staticmethod
        def cancel():
            proc.kill()
            proc.communicate()
    return Pending


def youtube_pages():
    """{page: 'QUIC' | 'TCP' | None}: which transport loads it whole, QUIC preferred. Both start
    at once; TCP is dropped as soon as QUIC got the page, so a frozen TCP costs no time."""
    pending = {(name, t): fetch(url, t) for name, url in YOUTUBE_PAGES.items() for t in TRANSPORTS}
    out = {}
    for name in YOUTUBE_PAGES:
        if pending[name, 'QUIC'].result():
            pending[name, 'TCP'].cancel()
            out[name] = 'QUIC'
        else:
            out[name] = 'TCP' if pending[name, 'TCP'].result() else None
    return out


def youtube_check(size=YOUTUBE_BYTES):
    """({check: ok}, speed B/s, transport): the pages, then a real video piece fast enough over
    QUIC or, failing that, TCP."""
    out = {name: t is not None for name, t in youtube_pages().items()}
    speed, transport = 0, None
    if all(out.values()):
        for attempt in range(2):     # an expired or refused link: fetch a new one once
            url = video_url()
            if not url:
                break
            for t in TRANSPORTS:
                got = fetch(url, t, size, timeout=10).result()
                if got > speed:
                    speed, transport = got, t
                if speed >= YOUTUBE_MIN_SPEED:
                    break
            if speed:
                break
            _video['url'] = None
    out['видео'] = speed >= YOUTUBE_MIN_SPEED
    return out, speed, transport


def check(timeout=5, voice=None):
    """Hosts from CHECKS that complete TLS on the direct path, plus the voice freeze check
    ('voice host:port' keys); all in parallel."""
    procs = tls(CHECKS, timeout)
    voice = voice_hosts() if voice is None else voice
    results = {}
    threads = [threading.Thread(target=lambda t=t: results.__setitem__(f'voice {t}', voice_check(t)))
               for t in voice]
    for t in threads:
        t.start()
    out = {url: p.wait() == 0 for url, p in procs.items()}
    for t in threads:
        t.join()
    return out | results


def restart():
    subprocess.run(['sudo', '-n', 'systemctl', 'restart', SERVICE], check=True,
                   capture_output=True, text=True)


def active():
    return subprocess.run(['systemctl', 'is-active', '-q', SERVICE]).returncode == 0


def tune(state, target='discord', progress=print):
    """Tune 'discord' (the main strategy), 'youtube' (its YouTube profile) or 'both'.
    Returns [{target, strategy, ok, of, speed?}]."""
    targets = ['discord', 'youtube'] if target == 'both' else [target]
    if any(t not in ('discord', 'youtube') for t in targets):
        raise ValueError(f'Неизвестная цель подбора: {target}')
    results = []
    for t in targets:
        step = lambda p, t=t: progress({**p, 'target': t})
        if t == 'discord':
            best, ok, of = tune_discord(state, step)
            results.append({'target': t, 'strategy': best, 'ok': ok, 'of': of})
        else:
            results.append({'target': t, **tune_youtube(state, step)})
    return results


def tune_youtube(state, progress=print):
    """Try YouTube profiles until one passes the pages and the video speed test CONFIRM times in a
    row; the main strategy (Discord and the rest) stays as it is. Order: the current one, those
    that passed before, the rest."""
    data = load(state)
    current = data['youtube'] or data['strategy']
    candidates = youtube_strategies()
    known = [n for n in data.get('youtube_good', []) if n in candidates and n != current]
    names = [current] + known + [n for n in candidates if n != current and n not in known]
    of = len(YOUTUBE_PAGES) + 1
    best, best_score, good = current, (-1, -1), []
    for i, name in enumerate(names, 1):
        save(state, youtube=name)
        restart()
        time.sleep(1.5)
        speeds = []
        for attempt in range(CONFIRM):
            result, speed, transport = youtube_check()
            speeds.append(speed)
            ok = sum(result.values())
            if ok < of:
                break
        speed = min(speeds)
        progress({'index': i, 'total': len(names), 'strategy': name, 'ok': ok, 'of': of,
                  'speed': speed, 'transport': transport, 'failed': [k for k, v in result.items() if not v]})
        if (ok, speed) > best_score:
            best, best_score = name, (ok, speed)
        if ok == of:
            good.append(name)
            break
    save(state, youtube=None if best == data['strategy'] else best,
         youtube_good=good + [n for n in known if n not in good],
         youtube_speed=best_score[1], youtube_tuned=time.strftime('%F %T'))
    restart()
    return {'strategy': best, 'ok': best_score[0], 'of': of, 'speed': best_score[1]}


def tune_discord(state, progress=print, names=None):
    """Try strategies until one passes every check (HTTPS and voice) CONFIRM times in a row.

    Order: the current strategy, then those that passed last time, then the rest. Voice hosts are
    taken once from Discord's log so every strategy faces the same servers. Returns
    (strategy, ok, of)."""
    data = load(state)
    original = data['strategy']
    known = [n for n in data.get('good', []) if n in strategies() and n != original]
    names = names or [original] + known + [n for n in strategies() if n != original and n not in known]
    voice = voice_hosts()
    best, best_score, good = original, (-1, -1), []
    of = len(CHECKS) + len(voice)
    for i, name in enumerate(names, 1):
        save(state, strategy=name)
        restart()
        time.sleep(1.5)
        for attempt in range(CONFIRM):
            result = check(voice=voice)
            ok = sum(result.values())
            if ok < of:
                break
        voice_ok = sum(v for k, v in result.items() if k.startswith('voice '))
        progress({'index': i, 'total': len(names), 'strategy': name, 'ok': ok, 'of': of,
                  'voice': f'{voice_ok}/{len(voice)}', 'failed': [k for k, v in result.items() if not v]})
        if (voice_ok, ok) > best_score:
            best, best_score = name, (voice_ok, ok)
        if ok == of:
            good.append(name)
            break
    save(state, strategy=best, good=good + [n for n in known if n not in good],
         voice_hosts=voice, tuned=time.strftime('%F %T'))
    restart()
    return best, best_score[1], of


def save(state, **changes):
    data = load(state)
    data.update(changes)
    if data['strategy'] not in strategies():
        raise ValueError(f'Нет стратегии {data["strategy"]}')
    if data.get('youtube') and data['youtube'] not in youtube_strategies():
        raise ValueError(f'В стратегии {data["youtube"]} нет профиля YouTube')
    path = state_path(state)
    tmp = path.with_suffix('.tmp')
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    os.replace(tmp, path)
    return data
