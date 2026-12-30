"""Opt-in public DNS and limited registry RDAP; no asset connection or enumeration."""
import json, re, shlex, threading, time
from datetime import date
from urllib.request import build_opener, HTTPSHandler, ProxyHandler, HTTPRedirectHandler, Request
from urllib.parse import urlencode, quote
from urllib.error import HTTPError, URLError
import ssl
from .analyze import domain, need, InputError, mapping, report, triage, spf_check, dmarc_check

MAX_RESPONSE=262144
DNS_URL='https://dns.google/resolve'
RDAP={'com':'https://rdap.verisign.com/com/v1/domain/','net':'https://rdap.verisign.com/net/v1/domain/'}
BLOCKED={'test','invalid','example','local','localhost','internal','onion','arpa','home','lan','corp'}
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None


def fetch_json(url):
    """Callers construct only fixed-provider HTTPS destinations; no custom proxies/redirects."""
    need(url.startswith(DNS_URL+'?') or any(url.startswith(v) for v in RDAP.values()),'Lookup destination rejected.')
    opener=build_opener(ProxyHandler({}),NoRedirect(),HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(Request(url,headers={'Accept':'application/json, application/rdap+json','User-Agent':'Ayamil-Defensive-Evidence/1.0'}),timeout=4) as response:
            if response.status!=200 or response.geturl()!=url: return None
            raw=response.read(MAX_RESPONSE+1)
            if len(raw)>MAX_RESPONSE: return None
            obj=json.loads(raw)
            return obj if isinstance(obj,dict) else None
    except (HTTPError,URLError,TimeoutError,OSError,ValueError,UnicodeError):
        return None


def scope_domain(value):
    name=domain(value); parts=name.split('.')
    need(parts[-1] not in BLOCKED and name not in ('example.com','example.net','example.org') and not name.endswith(('.example.com','.example.net','.example.org')), 'Public lookup cannot query reserved/private or example names.')
    need(not any(k.isdigit() for k in parts),'Ambiguous numeric labels are not allowed for public lookup.')
    return name


def txt_data(value):
    if not isinstance(value,str) or len(value)>4096: return None
    try: return ''.join(shlex.split(value)) if value.startswith('"') else value
    except ValueError: return None

class LiveLookup:
    def __init__(self, enabled=False, fetch=fetch_json, monotonic=time.monotonic):
        self.enabled=enabled; self.fetch=fetch; self.clock=monotonic; self.lock=threading.Lock(); self.last=None; self.scope=None

    def _dns(self,name,typ):
        url=DNS_URL+'?'+urlencode({'name':name,'type':typ,'cd':'0','do':'0','edns_client_subnet':'0.0.0.0/0'})
        obj=self.fetch(url)
        if not isinstance(obj,dict) or type(obj.get('Status')) is not int or obj['Status']!=0 or obj.get('TC') is True: return None,None
        q=obj.get('Question'); ans=obj.get('Answer',[])
        if not isinstance(q,list) or len(q)!=1 or not isinstance(q[0],dict) or q[0].get('type')!=typ or str(q[0].get('name','')).rstrip('.').lower()!=name: return None,None
        if not isinstance(ans,list) or len(ans)>100: return None,None
        accepted=[]
        for item in ans:
            if not isinstance(item,dict): return None,None
            if str(item.get('name','')).lower().rstrip('.')==name and item.get('type')==typ and isinstance(item.get('data'),str): accepted.append(item['data'])
        return accepted,obj.get('AD') is True

    def _rdap(self,name):
        parts=name.split('.')
        if len(parts)!=2 or parts[-1] not in RDAP: return None
        obj=self.fetch(RDAP[parts[-1]]+quote(name,safe=''))
        if not isinstance(obj,dict) or str(obj.get('ldhName','')).lower()!=name or obj.get('objectClassName')!='domain': return None
        # Never return entities, contacts, addresses, nameservers, handles, raw status strings or links.
        status=obj.get('status',[]); events=obj.get('events',[]); expiry=None
        if isinstance(events,list) and len(events)<=50:
            for event in events:
                if isinstance(event,dict) and event.get('eventAction')=='expiration':
                    try: expiry=(date.fromisoformat(str(event['eventDate'])[:10])-date.today()).days
                    except (ValueError,KeyError): pass
        return {'status_count':len(status) if isinstance(status,list) and len(status)<=50 else None,'days_to_expiry':expiry}

    def run(self,data):
        data=mapping(data,{'domain','authorized','consent_public','include_rdap'},{'domain','authorized','consent_public','include_rdap'})
        need(self.enabled,'Public lookup disabled by launcher. Offline evidence modules remain available.')
        need(data['authorized'] is True and data['consent_public'] is True,'Explicit authorization and provider disclosure consent are required.')
        need(type(data['include_rdap']) is bool,'Invalid RDAP choice.')
        name=scope_domain(data['domain'])
        need(self.lock.acquire(blocking=False),'A public lookup is already running.')
        try:
            now=self.clock(); need(self.last is None or now-self.last>=60,'Wait 60 seconds before another lookup.')
            need(self.scope is None or self.scope==name,'Public lookup is locked to one authorized domain per session; restart to change scope.')
            self.scope=name; self.last=now
            mx,mxa=self._dns(name,15); tx,txa=self._dns(name,16); dm,dma=self._dns('_dmarc.'+name,16); caa,caaa=self._dns(name,257)
            spf=[v for s in tx or [] if (v:=txt_data(s)) and v.lower().startswith('v=spf1')]; dmarc=[v for s in dm or [] if (v:=txt_data(s)) and v.lower().startswith('v=dmarc1')]
            rdap=self._rdap(name) if data['include_rdap'] else None
            checks=[]
            for label,arr in [('MX',mx),('CAA',caa)]: checks.append(triage(label.lower(),'unknown' if arr is None else 'observed' if arr else 'review',label+' public DNS count','Resolver response unavailable.' if arr is None else 'Exact-owner public records counted; targets withheld.' if arr else 'No matching exact-owner record returned; confirm configuration.'))
            ad=[a for a in (mxa,txa,dma,caaa) if a is not None]
            checks.append(triage('dnssec','observed' if len(ad)==4 and all(ad) else 'unknown','Resolver DNSSEC indicator','Google resolver reported all four response sets validated.' if len(ad)==4 and all(ad) else 'No complete set of affirmative validation indicators.'))
            checks.append(spf_check(spf) if tx is not None else triage('spf','unknown','SPF policy','Resolver response unavailable.'))
            checks.append(dmarc_check(dmarc) if dm is not None else triage('dmarc','unknown','DMARC policy','Resolver response unavailable.'))
            checks.append(triage('rdap','observed' if rdap else 'unknown','Registry metadata','Registry supplied aggregate domain metadata.' if rdap else 'Not selected, unsupported TLD or no exact-domain response. Offline RDAP import remains available.'))
            return report('public_lookup',{'dns_response_count':sum(x is not None for x in (mx,tx,dm,caa)),'mx_count':len(mx) if mx is not None else None,'caa_count':len(caa) if caa is not None else None,'spf_count':len(spf) if tx is not None else None,'dmarc_count':len(dmarc) if dm is not None else None,'rdap_status_count':rdap['status_count'] if rdap else None,'days_to_registry_expiry':rdap['days_to_expiry'] if rdap else None},checks,'Single-scope aggregate public DNS from Google; optional exact registrable .com/.net RDAP from Verisign. No endpoint visit, IP lookup, subdomain discovery, contact data, selector discovery, recursive SPF evaluation or independent DNSSEC validation.')
        finally: self.lock.release()
