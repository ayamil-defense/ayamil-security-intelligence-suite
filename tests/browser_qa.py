"""Optional actual GUI checks; Python Playwright and a Chromium binary required. Synthetic only."""
import json, os, sys, threading
from pathlib import Path
from tempfile import TemporaryDirectory
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from playwright.sync_api import sync_playwright, expect
from suite.server import LocalServer
from suite.live import LiveLookup, DNS_URL
from urllib.parse import urlsplit,parse_qs

ROOT=Path(__file__).resolve().parents[1]
SCREENSHOTS=Path(os.getenv('SCREENSHOT_DIR',str(ROOT/'docs/screenshots')))
SCREENSHOTS.mkdir(parents=True,exist_ok=True)
SCOPE='synthetic-org-demo.com'
def mock_public(url):
    if url.startswith(DNS_URL):
        q=parse_qs(urlsplit(url).query); name=q['name'][0]; typ=int(q['type'][0]); val='"v=DMARC1; p=reject"' if name.startswith('_dmarc.') else {15:'10 synthetic.invalid.',16:'"v=spf1 -all"',257:'0 issue "synthetic.invalid"'}[typ]
        return {'Status':0,'AD':True,'TC':False,'Question':[{'name':name+'.','type':typ}],'Answer':[{'name':name+'.','type':typ,'data':val}]}
    return {'objectClassName':'domain','ldhName':SCOPE,'events':[],'status':[]}

def serve(live=None):
    s=LocalServer(0,live=live);t=threading.Thread(target=s.serve_forever,daemon=True);t.start();return s,t

def main():
    checks=0
    with sync_playwright() as pw:
        executable=os.getenv('CHROMIUM_PATH'); kwargs={'executable_path':executable} if executable else {}
        b=pw.chromium.launch(headless=True,args=['--no-sandbox','--disable-dev-shm-usage'],**kwargs)
        s,t=serve()
        try:
            for width in (1440,390):
                ctx=b.new_context(viewport={'width':width,'height':1000 if width==1440 else 844},accept_downloads=True,reduced_motion='reduce'); page=ctx.new_page(); errors=[]; external=[];page.on('pageerror',lambda e:errors.append(str(e)));page.on('request',lambda r:external.append(r.url) if not r.url.startswith(s.origin+'/') else None)
                page.goto(s.origin+'/',wait_until='networkidle');page.locator('#topStatus').get_by_text('LOCAL SERVICE READY').count();expect(page.locator('#topStatus')).to_have_text('LOCAL SERVICE READY'); assert page.locator('#lookupState').inner_text().startswith('OFFLINE');checks+=1
                page.locator('#runAnalysis').click();assert 'authorized domain' in page.locator('#error').inner_text();checks+=1
                for mode in ('domain','email_dns','headers','url','tls','http_headers','hash','manifest','ioc','snapshot_drift'):
                    page.locator(f'[data-module="{mode}"]').click();page.locator('#hashDemo' if mode=='hash' else '#loadExample').click();page.locator('#authorized').check();page.locator('#runAnalysis').click();expect(page.locator('#resultState')).to_have_text('REVIEW COMPLETE',timeout=8000);assert page.locator('#checks .finding').count()>0;assert page.evaluate('document.documentElement.scrollWidth<=innerWidth+1');assert not errors and not external,(mode,errors,external)
                    if mode=='domain' and width==1440:page.evaluate('window.scrollTo(0,0)');page.screenshot(path=str(SCREENSHOTS/'domain-desktop.jpg'),full_page=True,quality=85)
                    if mode=='url' and width==1440:page.evaluate('window.scrollTo(0,0)');page.screenshot(path=str(SCREENSHOTS/'url-desktop.jpg'),full_page=True,quality=85)
                    if mode=='email_dns' and width==390:page.evaluate('window.scrollTo(0,0)');page.screenshot(path=str(SCREENSHOTS/'mail-mobile.jpg'),full_page=True,quality=85)
                    if mode=='snapshot_drift':
                        expect(page.locator('#checks .finding')).to_have_count(13)
                        facts=page.locator('#resultFacts').inner_text().upper()
                        assert 'COVERAGE GAINED' in facts and 'COVERAGE LOST' in facts
                        assert 'example.test' not in page.locator('#resultBody').inner_text()
                        page.evaluate('window.scrollTo(0,0)')
                        if width==1440: page.screenshot(path=str(SCREENSHOTS/'snapshot-drift-desktop.jpg'),full_page=False,quality=85)
                        checks+=1
                    print(width,mode,'PASS',flush=True);checks+=1
                assert page.locator('#mRuns').inner_text()=='10';page.locator('[data-module="report"]').click();assert page.locator('.report-summary').count()==10;checks+=1
                with TemporaryDirectory() as temp:
                    for name,button in [('report.json','#exportJson'),('report.html','#exportHtml')]:
                        with page.expect_download() as dl:page.locator(button).click()
                        target=Path(temp)/name;dl.value.save_as(target);raw=target.read_text();assert 'example.test' not in raw and 'sample.invalid' not in raw and 'token=' not in raw and 'ba7816bf' not in raw and 'notice@example' not in raw;checks+=1
                        if name.endswith('.json'):assert len(json.loads(raw)['reviews'])==10
                page.locator('[data-module="public_lookup"]').click();assert page.locator('#runAnalysis').is_disabled();checks+=1
                page.locator('#scopeDomain').fill('different.test');assert page.locator('#mRuns').inner_text()=='0' and not page.locator('#authorized').is_checked();checks+=1
                assert not errors and not external,(errors,external);ctx.close()
        finally:s.shutdown();s.server_close();t.join()
        # UI public mode exercised ONLY with injectable fake provider; no real domain query.
        live,t=serve(LiveLookup(True,mock_public));
        try:
            ctx=b.new_context(viewport={'width':1440,'height':1000});page=ctx.new_page();requests=[];page.on('request',lambda r:requests.append(r.url));page.goto(live.origin+'/',wait_until='networkidle');page.locator('[data-module="public_lookup"]').click();page.locator('#scopeDomain').fill(SCOPE);page.locator('#authorized').check();page.locator('#runAnalysis').click();expect(page.locator('#error')).to_contain_text('consent');checks+=1
            page.locator('#publicConsent').check();page.locator('#includeRdap').check();page.locator('#runAnalysis').click();expect(page.locator('#resultState')).to_have_text('REVIEW COMPLETE',timeout=8000);assert page.locator('#resultFacts').inner_text().find('DNS RESPONSE COUNT')>=0;checks+=1
            page.locator('#runAnalysis').click();expect(page.locator('#error')).to_contain_text('60 seconds');checks+=1
            assert all(u.startswith(live.origin+'/') for u in requests);ctx.close()
        finally:live.shutdown();live.server_close();t.join()
        b.close()
    print(f'GUI QA PASS {checks} scenarios; actual synthetic runtime screenshots exported.',flush=True)
if __name__=='__main__':main()
