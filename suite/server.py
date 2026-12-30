"""Loopback-only local GUI server. Strict request and response boundaries."""
import argparse, json, mimetypes, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from . import VERSION
from .analyze import dispatch, InputError
from .live import LiveLookup

ROOT=Path(__file__).resolve().parents[1]
ROUTES={'/':('static/index.html','text/html; charset=utf-8'),'/favicon.svg':('static/favicon.svg','image/svg+xml'),'/style.css':('static/style.css','text/css; charset=utf-8'),'/app.js':('static/app.js','text/javascript; charset=utf-8'),'/example-cert.pem':('fixtures/demo-certificate.pem','text/plain; charset=utf-8')}
MAX_BODY=1500000

def unique_pairs(pairs):
    out={}
    for k,v in pairs:
        if k in out: raise ValueError('duplicate key')
        out[k]=v
    return out

def reject_constant(_): raise ValueError('invalid numeric constant')

class LocalServer(HTTPServer):
    def __init__(self, port=8765, public_lookup=False, live=None):
        super().__init__(('127.0.0.1',port), Handler)
        self.origin=f'http://127.0.0.1:{self.server_address[1]}'
        self.host=f'127.0.0.1:{self.server_address[1]}'
        self.live=live or LiveLookup(enabled=public_lookup)

class Handler(BaseHTTPRequestHandler):
    server_version='AyamilLocal'; sys_version=''
    def setup(self):
        self.request.settimeout(15); super().setup()
    def log_message(self,*args): pass
    def _headers(self,status,ctype,length):
        self.send_response(status)
        self.send_header('Content-Type',ctype); self.send_header('Content-Length',str(length))
        self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('X-Frame-Options','DENY'); self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.send_header('Permissions-Policy','camera=(), microphone=(), geolocation=(), payment=()')
        self.end_headers()
    def _send(self,status,ctype,body):
        self._headers(status,ctype,len(body)); self.wfile.write(body)
    def _json(self,status,data): self._send(status,'application/json; charset=utf-8',json.dumps(data,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode('utf-8'))
    def _host_ok(self): return self.headers.get_all('Host',[])==[self.server.host]
    def _origin_ok(self): return self.headers.get_all('Origin',[])==[self.server.origin] and self.headers.get('Sec-Fetch-Site','same-origin')=='same-origin'
    def do_GET(self):
        if not self._host_ok(): return self._json(403,{'error':'Host rejected. Use the printed loopback URL.'})
        if self.path=='/api/health': return self._json(200,{'service':'Ayamil Security Intelligence','version':VERSION,'public_lookup_enabled':self.server.live.enabled,'status':'ready'})
        route=ROUTES.get(self.path)
        if route is None: return self._json(404,{'error':'Route not found.'})
        self._send(200,route[1],(ROOT/route[0]).read_bytes())
    def do_POST(self):
        if not self._host_ok() or not self._origin_ok(): return self._json(403,{'error':'Request origin rejected.'})
        if self.path not in ('/api/analyze','/api/public-lookup'): return self._json(404,{'error':'Route not found.'})
        if self.headers.get('Content-Type')!='application/json' or self.headers.get('Transfer-Encoding'): return self._json(415,{'error':'Only fixed-length application/json is accepted.'})
        lengths=self.headers.get_all('Content-Length',[])
        if len(lengths)!=1 or not lengths[0].isdigit() or not 0<int(lengths[0])<=MAX_BODY: return self._json(413,{'error':'Invalid body length.'})
        try:
            raw=self.rfile.read(int(lengths[0])); data=json.loads(raw.decode('utf-8'),object_pairs_hook=unique_pairs,parse_constant=reject_constant)
            result=dispatch(data) if self.path=='/api/analyze' else self.server.live.run(data)
            self._json(200,result)
        except InputError as exc: self._json(400,{'error':str(exc)})
        except (ValueError,TypeError,KeyError,OverflowError,RecursionError,TimeoutError): self._json(400,{'error':'Invalid, ambiguous or oversized evidence. Check the selected module format.'})
        except Exception: self._json(500,{'error':'Analysis could not be completed. Input was not saved.'})
    def do_OPTIONS(self): self._json(405,{'error':'Cross-origin requests are not supported.'})


def main():
    p=argparse.ArgumentParser(description='Local defensive evidence workspace')
    p.add_argument('--port',type=int,default=8765); p.add_argument('--enable-public-lookup',action='store_true',help='Enable opt-in scoped public DNS and limited registry RDAP (requires consent in UI).')
    a=p.parse_args(); p.error('Port must be 1–65535') if not 1<=a.port<=65535 else None
    with LocalServer(a.port,a.enable_public_lookup) as server:
        print(f'Ayamil Security Intelligence {VERSION}\nOpen {server.origin}/\nPublic lookup: {"opt-in enabled" if a.enable_public_lookup else "disabled (offline default)"}\nCtrl+C stops session.',flush=True)
        try: server.serve_forever()
        except KeyboardInterrupt: pass
if __name__=='__main__': main()
