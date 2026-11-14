"""Print a googlevideo link of a YouTube video, fetched from the ISP's IP: `ytlink.py URL FORMAT`.

Runs under the interpreter that has yt_dlp (zapret.ytdlp_python). Every request of yt-dlp goes
through curl-direct (an exception: direct path, ISP IP) with HTTP/3 when the server offers it.
googlevideo links are bound to the IP that asked for them; through the VPN YouTube asks to sign in
("confirm you're not a bot"), and plain TCP to www.youtube.com freezes on this ISP while QUIC works,
the same way it does for Chromium.
"""
import io
from pathlib import Path
import subprocess
import sys
import tempfile

import yt_dlp
from yt_dlp.networking.common import RequestHandler, Response, register_preference, register_rh
from yt_dlp.networking.exceptions import HTTPError, TransportError

CURL_DIRECT = Path.home() / '.local' / 'bin' / 'curl-direct'


@register_rh
class CurlDirectRH(RequestHandler):
    RH_KEY = 'CurlDirect'
    RH_NAME = 'curl-direct'
    _SUPPORTED_URL_SCHEMES = ('http', 'https')

    def _send(self, request):
        with tempfile.TemporaryDirectory() as tmp:
            head, body = Path(tmp) / 'head', Path(tmp) / 'body'
            args = [str(CURL_DIRECT), '-sS', '--http3', '-L', '-m', '20', '-X', request.method,
                    '-D', str(head), '-o', str(body), '-w', '%{http_code} %{url_effective}']
            for key, value in request.headers.items():
                args += ['-H', f'{key}: {value}']
            data = request.data
            if data is not None and not isinstance(data, bytes):
                data = data.read()
            if data is not None:
                args += ['--data-binary', '@-']
            proc = subprocess.run(args + [request.url], input=data, capture_output=True)
            if proc.returncode:
                raise TransportError(f'curl-direct: {proc.stderr.decode(errors="replace").strip()}')
            code, url = proc.stdout.decode().split(' ', 1)
            # -L keeps every hop's headers: the last block is the final response.
            blocks = [b for b in head.read_bytes().decode('latin-1').split('\r\n\r\n') if b.strip()]
            headers = {}
            for line in blocks[-1].split('\r\n')[1:]:
                key, _, value = line.partition(':')
                headers[key.strip()] = value.strip()
            response = Response(io.BytesIO(body.read_bytes()), url, headers, int(code))
        if response.status >= 400:
            raise HTTPError(response)
        return response


@register_preference(CurlDirectRH)
def prefer_curl_direct(handler, request):
    return 10_000


if __name__ == '__main__':
    with yt_dlp.YoutubeDL({'quiet': True, 'no_warnings': True, 'format': sys.argv[2]}) as ydl:
        print(ydl.extract_info(sys.argv[1], download=False)['url'])
