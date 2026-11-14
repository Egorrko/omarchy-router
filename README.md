# omarchy-router

Per-app VPN bypass for Happ on Omarchy: свой sing-box с TUN отправляет выбранные приложения напрямую, остальное — в локальный SOCKS Happ (127.0.0.1:10808, режим TUN в Happ выключен), а nftables-guard не даёт трафику уйти в интернет мимо VPN и исключений. Что и почему — в `CONTEXT.md` и `DESIGN.md`.

## Установка и панель

```
sudo ./omarchy_router.py install     # sing-box, zapret, юниты, sudoers, панель, пункт в меню Omarchy
omarchy-router open                  # SUPER+SHIFT+V: панель http://127.0.0.1:7377
omarchy-router off                   # аварийно снять защиту
omarchy-router zapret-tune --target discord|youtube|both   # подбор стратегии zapret (то же — кнопки в панели)
python3 check_prototype.py /usr/bin/sing-box   # проверка в изолированном netns, без root
```

`install` кладёт `~/.local/bin/curl-direct` — копию системного curl (в Arch он с HTTP/3) — и добавляет её
в исключения: ею проверки zapret и панель меряют прямой путь. Для YouTube-проверки нужен `yt-dlp`
(`sudo pacman -S yt-dlp`).

Панель (`web.py` + `web.html`, user-сервис `omarchy-router-web`) показывает каждый слой отдельно
(прямой интернет, Happ, VPN, Discord через zapret, Tailscale), чинит упавшее кнопкой «Починить сеть»,
редактирует исключения и управляет zapret. Слушает только 127.0.0.1; API требует токен страницы.

Исключение — путь исполняемого файла из запущенных процессов. Исключения лежат в
`~/.config/omarchy-router/rules.json` (local rule-set sing-box) и применяются без перезапуска: sing-box
сам перечитывает файл, сеть не моргает. Пути, которые меняются от запуска к запуску, хранятся шаблоном:
AppImage — `/tmp/.mount_FreakR*/FreakRating`, Discord — `.../discord/app-*/Discord`. Игры под Proton/Wine
добавляются сборкой целиком (одна строка «Proton - Experimental»).

## zapret для прямого трафика

Трафик исключений выходит напрямую и попадает под DPI. Для него работает `omarchy-zapret.service`:
nfqws (`bin/nfqws`) со стратегией Flowseal из `zapret-discord-youtube-linux/*.bat` (выбор — в
`~/.config/omarchy-router/zapret.json`). Очередь — наша таблица `inet omarchy-zapret` с флагом
`bypass`: упавший, зависший или перезапускаемый nfqws ломает только обход DPI, а не весь интернет.

Подбор стратегии (`omarchy-router zapret-tune`, кнопка в панели) проверяет не только HTTPS-хосты Discord,
но и голос. Клиент держит WebSocket к `wss://c-<dc>-<id>.discord.media` на портах Cloudflare
2053/2083/2087/2096/8443. DPI пропускает TLS-рукопожатие и замораживает соединение примерно после 16 КБ.
Heartbeat остаётся без ответа, Discord переподключается по кругу, и голос не встаёт. Проверка берёт
свежие голосовые серверы из `~/.config/discord/logs/renderer_js.log` и делает 12 запросов (~60 КБ)
по одному соединению. Стратегия выбирается, только если дважды подряд проходит всё. Порядок перебора:
текущая стратегия, затем прошедшие проверку в прошлый раз (`good` в `zapret.json`), затем остальные.

Панель сама следит за этим логом. Два `[HEARTBEAT ACK TIMEOUT]` за 2 минуты, подтверждённые проверкой
сервера из звонка, запускают подбор: не чаще раза в 10 минут, с уведомлением. Discord возобновляет
звонок сам.

### YouTube отдельно от Discord

В каждой стратегии Flowseal у YouTube свой профиль nfqws (TCP 443 + `lists/list-google.txt`).
Поэтому YouTube подбирается отдельно: nfqws берёт этот профиль из стратегии `youtube` в
`zapret.json`, а остальные профили — из основной `strategy` (`zapret.compose`). Подбор для Discord
меняет только основную стратегию, подбор для YouTube — только профиль YouTube. Работают оба
одновременно, переключать ничего не нужно. `youtube: null` — профиль из основной стратегии.

```bash
omarchy-router zapret-tune --target youtube   # или discord (по умолчанию), both
```

Проверка повторяет Chromium: сначала QUIC, потом TCP. TLS-рукопожатия и коротких ответов мало:
`generate_204` проходит, а страница видео по TCP замерзает с нулём байт. Поэтому проверка грузит
страницу видео и превью, затем 8 МБ настоящего видео (Big Buck Bunny с канала Blender) и ждёт от
1 МБ/с, дважды подряд. Ссылку на видео даёт `ytlink.py` — yt-dlp, у которого все запросы идут через
`curl-direct` с HTTP/3: ссылки `googlevideo` привязаны к IP, который их запросил (нужен IP
провайдера), через VPN YouTube просит войти, а TCP до `www.youtube.com` у этого провайдера замерзает.
Нужен `yt-dlp` из пакетов; `ytlink.py` запускается тем интерпретатором, который указан в его shebang.

Автоподбор: раз в 30 минут панель проверяет YouTube напрямую (страницы и 3 МБ видео). Два провала подряд —
уведомление и подбор профиля YouTube. Если полностью рабочего профиля нет, следующий автоподбор — не
раньше чем через 3 часа. Пока нет прямого интернета или zapret остановлен, проверка не идёт.

zapret-rust больше не используется: в его nft-правилах `bypass` не доходит до ядра (поле `"bypass": true`
вместо `flags`), поэтому остановка nfqws роняла все новые соединения на uplink, включая сам VPN, а
очистка оставляла правила (накапливались копии). Ещё он резал `--dpi-desync-fooling=ts,md5sig` по запятой.
`install` останавливает его и удаляет его таблицу.

Guard пропускает пакеты nfqws с меткой `0x40000000`, а TUN не забирает его сырые сокеты (`exclude_uid`).
Uplink определяется по маршруту по умолчанию в `main`. Пакеты tailscaled (метка `0x80000`) zapret не трогает.

## VPN-клиент: Happ или NetBird

Роутер отправляет всё, кроме исключений, в локальный SOCKS выбранного клиента. Выбор — блок
«VPN-клиент» в панели, хранится в `~/.config/omarchy-router/upstream.json` (нет файла — Happ).
Переключение перезапускает `omarchy-router.service`: открытые соединения рвутся на пару секунд.
Без интернета переключение не оставит: сначала панель проверяет выход в интернет через SOCKS
нового клиента и при неудаче не переключает (для NetBird называет причину, например NeedsLogin);
если после перезапуска роутер не выходит в интернет, возвращается прежний клиент.
Исключения, guard, zapret, DNS через VPN и Tailscale работают одинаково с обоими клиентами.

| Клиент | SOCKS | Ядро (идёт напрямую, резолвит через 77.88.8.8) |
|---|---|---|
| Happ | 127.0.0.1:10808 | `/opt/happ/bin/core/xray` |
| NetBird | 127.0.0.1:1080 | `/usr/bin/netbird` |

NetBird (`netbird-bin` из AUR) работает в режиме netstack: `install` ставит `netbird.service`
с `NB_USE_NETSTACK_MODE=true`. В этом режиме клиент не добавляет маршрутов, ip rule, nft-таблиц
и не меняет DNS — только SOCKS5, чей TCP и UDP идут в сеть NetBird. Чтобы через него шёл интернет,
в сети NetBird нужен выходной узел (network route `0.0.0.0/0`), а на машине — `netbird up`
и выбранный маршрут (`netbird status -d`). Обычный режим NetBird (`netbird service install`)
не годится: его ip rule с приоритетом 105/110 стоят раньше наших и уводят весь трафик мимо исключений.

## Tailscale рядом

Guard пропускает `tailscale0` и сокеты tailscaled (метка `0x80000/0xff0000`) — пиры соединяются
напрямую. Адреса tailnet исключены из TUN (`route_exclude_address`). DNS приложений остаётся
через VPN (`sudo tailscale set --accept-dns=false`, обычный resolv.conf), а имена `*.ts.net`
sing-box спрашивает у MagicDNS 100.100.100.100.

Проверка, что фейки уходят в сеть (открыть сайт из hostlist приложением-исключением):

```
sudo nft list chain inet omarchy-router egress | grep counter
```
