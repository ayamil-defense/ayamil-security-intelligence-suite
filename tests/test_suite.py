import base64, hashlib, http.client, json, threading, unittest
from datetime import date
from pathlib import Path
from urllib.parse import parse_qs,urlsplit
from suite.analyze import *
from suite.live import LiveLookup, scope_domain, DNS_URL, RDAP, txt_data
from suite.server import LocalServer

SCOPE='example.test'
CERT=Path('fixtures/demo-certificate.pem').read_text()
def snapshot(**kwargs):
    data={'domain':SCOPE,'captured_on':date.today().isoformat(),'dns':{'mx_count':2,'caa_count':1,'dnssec_validated':True,'spf':['v=spf1 -all'],'dmarc':['v=DMARC1; p=reject'],'dkim':[]},'rdap':{'registered_on':'2020-01-01','expires_on':'2035-01-01','statuses':['client transfer prohibited']},'hosting':{'ip':'192.0.2.1','asn':64512,'registry':'unknown','country_code':'ZZ'}}
    data.update(kwargs);return data

def analyze(module,payload,**kwargs): return dispatch({'module':module,'domain':SCOPE,'authorized':True,'payload':payload,**kwargs})
def level(r,code): return next(c['level'] for c in r['report']['checks'] if c['code']==code)

class EvidenceTests(unittest.TestCase):
    def test_scope_normalization(self): self.assertEqual(domain('EXAMPLE.TEST.'),SCOPE)
    def test_scope_bad(self):
        for name in ('https://example.test','192.0.2.1','example.test..','x/y','user@host.test','-bad.test','bad..test','one','example.test\nother.test'):
            with self.subTest(name=name),self.assertRaises(InputError): domain(name)
    def test_scope_boundary(self): self.assertFalse(inside('notexample.test',SCOPE));self.assertTrue(inside('mail.example.test',SCOPE))
    def test_authorization_required(self):
        with self.assertRaises(InputError): dispatch({'module':'domain','domain':SCOPE,'authorized':False,'payload':snapshot()})
    def test_unknown_module(self):
        with self.assertRaises(InputError): analyze('bad',{})
    def test_snapshot(self):
        r=analyze('domain',snapshot());self.assertEqual(r['report']['facts']['mx_count'],2);self.assertNotIn('192.0.2.1',json.dumps(r));self.assertNotIn(SCOPE,json.dumps(r))
    def test_snapshot_scope(self):
        with self.assertRaises(InputError): analyze('domain',snapshot(domain='other.test'))
    def test_snapshot_extraneous_contact(self):
        with self.assertRaises(InputError): analyze('domain',snapshot(contacts=['private@example.test']))
    def test_snapshot_stale(self): self.assertEqual(level(analyze('domain',snapshot(captured_on='2025-01-01')),'capture-age'),'review')
    def test_snapshot_future(self):
        with self.assertRaises(InputError): analyze('domain',snapshot(captured_on='2099-01-01'))
    def test_snapshot_missing(self): self.assertEqual(level(analyze('domain',{'domain':SCOPE,'captured_on':date.today().isoformat(),'dns':{}}),'mx_count'),'unknown')
    def test_snapshot_wrong_count(self):
        with self.assertRaises(InputError): analyze('domain',snapshot(dns={'mx_count':True}))
    def test_snapshot_duplicate_json(self):
        with self.assertRaises(InputError): analyze('domain','{"domain":"example.test","domain":"other.test","dns":{}}')
    def test_snapshot_infinity(self):
        with self.assertRaises(InputError): analyze('domain','{"dns":NaN}')
    def test_policy_count_missing_vs_empty(self):
        r=analyze('email_dns',snapshot(dns={'spf':[]}))['report']
        self.assertEqual(r['facts']['spf_record_count'],0)
        self.assertIsNone(r['facts']['dmarc_record_count'])
        self.assertIsNone(r['facts']['dkim_record_count'])
        self.assertIn('explicitly empty',r['checks'][0]['rationale'])
        self.assertIn('unavailable',r['checks'][1]['rationale'])
        self.assertTrue(all(c['level']=='unknown' for c in r['checks']))
    def test_rdap_status_count_missing_vs_empty(self):
        self.assertIsNone(analyze('domain',snapshot(rdap={}))['report']['facts']['rdap_status_count'])
        self.assertEqual(analyze('domain',snapshot(rdap={'statuses':[]}))['report']['facts']['rdap_status_count'],0)
    def test_spf_fail(self): self.assertEqual(level(analyze('email_dns',snapshot()),'spf'),'observed')
    def test_spf_unrestricted(self): self.assertEqual(level(analyze('email_dns',snapshot(dns={'spf':['v=spf1 +all']})),'spf'),'attention')
    def test_spf_multiple(self): self.assertEqual(level(analyze('email_dns',snapshot(dns={'spf':['v=spf1 -all','v=spf1 ~all']})),'spf'),'attention')
    def test_dmarc_none(self): self.assertEqual(level(analyze('email_dns',snapshot(dns={'dmarc':['v=DMARC1; p=none']})),'dmarc'),'review')
    def test_dmarc_multiple(self): self.assertEqual(level(analyze('email_dns',snapshot(dns={'dmarc':['v=DMARC1; p=reject; p=none']})),'dmarc'),'review')
    def test_dmarc_percent(self): self.assertEqual(level(analyze('email_dns',snapshot(dns={'dmarc':['v=DMARC1; p=reject; pct=20']})),'dmarc'),'review')
    def test_dkim_no_discovery(self): self.assertEqual(level(analyze('email_dns',snapshot()),'dkim'),'unknown')
    def test_dkim_bad(self): self.assertEqual(level(analyze('email_dns',snapshot(dns={'dkim':['v=DKIM1; p=invalid??']})),'dkim'),'review')
    def test_dkim_valid_ed25519(self):
        raw=ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        v='v=DKIM1; k=ed25519; p='+base64.b64encode(raw).decode();r=analyze('email_dns',snapshot(dns={'dkim':[v]}));self.assertEqual(level(r,'dkim'),'observed');self.assertNotIn(v,json.dumps(r))
    def test_headers_redaction(self):
        r=analyze('headers','From: Private Name <secret@example.test>\nReply-To: other@third.test\nAuthentication-Results: mx.example.test; spf=pass; dkim=fail; dmarc=pass\nReceived: from 192.0.2.9 by host\n');j=json.dumps(r);self.assertEqual(r['report']['facts']['spf_claimed_result'],'pass');self.assertEqual(level(r,'spf-header'),'unknown');self.assertEqual(level(r,'dkim-header'),'review');self.assertNotIn('secret@',j);self.assertNotIn('192.0.2.9',j);self.assertFalse(r['report']['facts']['reply_to_scope_match'])
    def test_headers_refuse_body(self):
        with self.assertRaises(InputError): analyze('headers','From: x@example.test\n\nsecret body')
    def test_headers_invalid(self):
        with self.assertRaises(InputError): analyze('headers','not a header')
    def test_url_scope(self): self.assertTrue(analyze('url','https://mail.example.test/a?private=yes')['report']['facts']['host_scope_match'])
    def test_url_userinfo(self):
        r=analyze('url','https://example.test:secret@other.test/a?token=private');self.assertTrue(r['report']['facts']['userinfo_present']);self.assertFalse(r['report']['facts']['host_scope_match']);self.assertNotIn('secret',json.dumps(r));self.assertNotIn('token=private',json.dumps(r))
    def test_url_invalid(self):
        for u in ('file:///etc/passwd','https://example.test\\@x.test','http://example.test:65536','https://%65xample.test','\thttps://example.test','https://example.test\n'):
            with self.subTest(u=u),self.assertRaises(InputError): analyze('url',u)
    def test_url_international(self): self.assertTrue(analyze('url','https://exämple.test/')['report']['facts']['idna_indicator'])
    def test_url_literal(self): self.assertTrue(analyze('url','http://192.0.2.1')['report']['facts']['literal_ip'])
    def test_tls_demo(self):
        r=analyze('tls',CERT);self.assertTrue(r['report']['facts']['dns_san_scope_match']);self.assertEqual(r['report']['facts']['key_bits'],2048);self.assertIn('certificate_sha256',r['local_detail']);self.assertNotIn(r['local_detail']['certificate_sha256'],json.dumps(r['report']))
    def test_tls_scope_mismatch(self): self.assertFalse(cert_metadata(CERT,'wrong.test')['report']['facts']['dns_san_scope_match'])
    def test_tls_reject_chain_key(self):
        for s in (CERT+CERT,'-----BEGIN PRIVATE KEY-----\nDEMO\n-----END PRIVATE KEY-----',CERT+'\nsecret'):
            with self.subTest(s=s[:25]),self.assertRaises(InputError): analyze('tls',s)
    def test_http_headers(self):
        r=analyze('http_headers','HTTP/1.1 200 OK\nContent-Security-Policy: default-src \'self\'; frame-ancestors \'none\'\nX-Content-Type-Options: nosniff\nSet-Cookie: priv=secret; Secure; HttpOnly\n');self.assertEqual(level(r,'frame'),'observed');self.assertNotIn('secret',json.dumps(r));self.assertEqual(r['report']['facts']['cookies_without_secure'],0)
    def test_http_cookie_review(self): self.assertEqual(level(analyze('http_headers','Set-Cookie: hidden=value'),'cookie-flags'),'review')
    def test_http_bad(self):
        with self.assertRaises(InputError): analyze('http_headers','Not header')
    def test_hash_match(self):
        r=analyze('hash','YWJj',expected=hashlib.sha256(b'abc').hexdigest());self.assertTrue(r['report']['facts']['digest_match']);self.assertEqual(r['local_detail']['computed_sha256'],hashlib.sha256(b'abc').hexdigest());self.assertNotIn(r['local_detail']['computed_sha256'],json.dumps(r['report']))
    def test_hash_mismatch(self): self.assertEqual(level(analyze('hash','YWJj',expected='0'*64),'sha256'),'attention')
    def test_hash_invalid(self):
        with self.assertRaises(InputError): analyze('hash','***',expected='0'*64)
    def test_hash_limit(self):
        with self.assertRaises(InputError): analyze('hash','A'*1398105,expected='0'*64)
    def test_manifest(self):
        r=analyze('manifest',{'baseline':[{'label':'private-a','sha256':'a'*64},{'label':'b','sha256':'b'*64}],'candidate':[{'label':'private-a','sha256':'c'*64},{'label':'c','sha256':'d'*64}]});self.assertEqual((r['report']['facts']['added'],r['report']['facts']['removed'],r['report']['facts']['digest_changed']),(1,1,1));self.assertNotIn('private-a',json.dumps(r))
    def test_manifest_duplicate(self):
        row={'label':'x','sha256':'a'*64}
        with self.assertRaises(InputError): analyze('manifest',{'baseline':[row,row],'candidate':[]})
    def test_ioc_match(self): self.assertTrue(analyze('ioc',{'type':'domain','candidate':'Other.TEST.','indicators':['other.test','example.test']})['report']['facts']['exact_match'])
    def test_ioc_no_subdomain_inference(self): self.assertFalse(analyze('ioc',{'type':'domain','candidate':'a.other.test','indicators':['other.test']})['report']['facts']['exact_match'])
    def test_ioc_ip_family(self):
        with self.assertRaises(InputError): analyze('ioc',{'type':'ipv4','candidate':'::1','indicators':[]})

class LiveTests(unittest.TestCase):
    def setUp(self): self.calls=[];self.now=100.0;self.name='synthetic-org-demo.com';self.data={'domain':self.name,'authorized':True,'consent_public':True,'include_rdap':True}
    def mock(self,url):
        self.calls.append(url)
        if url.startswith(DNS_URL):
            p=parse_qs(urlsplit(url).query); name=p['name'][0];typ=int(p['type'][0]);val={15:'10 mail.synthetic.invalid.',16:'"v=spf1 -all"',257:'0 issue "example.invalid"'}[typ];val='"v=DMARC1; p=reject"' if name.startswith('_dmarc.') else val
            return {'Status':0,'TC':False,'AD':True,'Question':[{'name':name+'.','type':typ}],'Answer':[{'name':name+'.','type':typ,'data':val},{'name':'unrelated.invalid.','type':typ,'data':'PRIVATE'}]}
        return {'objectClassName':'domain','ldhName':self.name,'status':['client transfer prohibited'],'events':[{'eventAction':'expiration','eventDate':'2035-01-01T00:00:00Z'}],'entities':[{'private':'do not return'}]}
    def engine(self,enabled=True):return LiveLookup(enabled,self.mock,lambda:self.now)
    def test_disabled_default(self):
        with self.assertRaises(InputError): self.engine(False).run(self.data)
        self.assertFalse(self.calls)
    def test_explicit_consent(self):
        with self.assertRaises(InputError): self.engine().run({**self.data,'consent_public':False})
        self.assertFalse(self.calls)
    def test_reserved_scope(self):
        for v in ('example.test','localhost.local','foo.onion','example.com','sub.example.com','192.0.2.1'):
            with self.subTest(v=v),self.assertRaises(InputError): scope_domain(v)
    def test_exact_queries(self):
        r=self.engine().run(self.data);self.assertEqual(len(self.calls),5);self.assertEqual(r['report']['facts']['dns_response_count'],4);self.assertEqual(r['report']['facts']['mx_count'],1);self.assertEqual(r['report']['facts']['rdap_status_count'],1)
        self.assertEqual([parse_qs(urlsplit(u).query)['name'][0] for u in self.calls[:4]],[self.name,self.name,'_dmarc.'+self.name,self.name]);self.assertEqual(self.calls[-1],RDAP['com']+self.name);self.assertNotIn('private',json.dumps(r).lower());self.assertNotIn(self.name,json.dumps(r))
    def test_rate_and_scope_lock(self):
        l=self.engine();l.run(self.data)
        with self.assertRaises(InputError):l.run(self.data)
        self.now+=61
        with self.assertRaises(InputError):l.run({**self.data,'domain':'another-synthetic-demo.net'})
        self.assertEqual(len(self.calls),5)
    def test_unsupported_rdap(self):
        r=self.engine().run({**self.data,'domain':'synthetic-demo.org'});self.assertEqual(len(self.calls),4);self.assertIsNone(r['report']['facts']['rdap_status_count'])
    def test_lookup_partial(self):
        l=LiveLookup(True,lambda u:None,lambda:100);r=l.run(self.data);self.assertEqual(r['report']['facts']['dns_response_count'],0);self.assertEqual(level(r,'spf'),'unknown')
    def test_txt_chunks(self):self.assertEqual(txt_data('"v=spf1 ""-all"'),'v=spf1 -all')

class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server=LocalServer(0);cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True);cls.thread.start();cls.host=cls.server.host;cls.origin=cls.server.origin;cls.port=cls.server.server_address[1]
    @classmethod
    def tearDownClass(cls):cls.server.shutdown();cls.server.server_close();cls.thread.join()
    def request(self,method,path,data=None,headers=None,raw=None):
        conn=http.client.HTTPConnection('127.0.0.1',self.port,timeout=4); h={'Host':self.host,**(headers or {})}; body=raw if raw is not None else json.dumps(data) if data is not None else None
        if body is not None:h={'Content-Type':'application/json','Origin':self.origin,**h}
        conn.request(method,path,body,h);r=conn.getresponse();answer=(r.status,r.read(),dict(r.getheaders()));conn.close();return answer
    def test_health(self):
        status,body,h=self.request('GET','/api/health');self.assertEqual(status,200);self.assertFalse(json.loads(body)['public_lookup_enabled']);self.assertIn('frame-ancestors',h['Content-Security-Policy']);self.assertEqual(h['Cache-Control'],'no-store')
    def test_host_rejection(self): self.assertEqual(self.request('GET','/',headers={'Host':'foreign.invalid'})[0],403)
    def test_traversal(self): self.assertEqual(self.request('GET','/../suite/analyze.py')[0],404)
    def test_post_cross_origin(self):self.assertEqual(self.request('POST','/api/analyze',{},headers={'Origin':'http://foreign.invalid'})[0],403)
    def test_post_wrong_content_type(self):self.assertEqual(self.request('POST','/api/analyze',{},headers={'Content-Type':'text/plain'})[0],415)
    def test_duplicate_json(self):self.assertEqual(self.request('POST','/api/analyze',raw='{"module":"domain","module":"hash"}')[0],400)
    def test_real_analysis(self):
        result=self.request('POST','/api/analyze',{'module':'domain','authorized':True,'domain':SCOPE,'payload':snapshot()});self.assertEqual(result[0],200);self.assertEqual(json.loads(result[1])['report']['module'],'domain')
    def test_live_default(self): self.assertEqual(self.request('POST','/api/public-lookup',{'domain':'synthetic-demo.com','authorized':True,'consent_public':True,'include_rdap':False})[0],400)

if __name__=='__main__':unittest.main()
