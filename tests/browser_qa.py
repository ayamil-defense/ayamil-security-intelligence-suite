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


def input_isolation_and_history(browser, server):
    """Deterministic delayed synthetic file/certificate reads and real local report exports."""
    checks = 0
    ctx = browser.new_context(viewport={'width':1440,'height':1000},accept_downloads=True,reduced_motion='reduce')
    page = ctx.new_page()
    errors, external = [], []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.on('request', lambda request: external.append(request.url) if not request.url.startswith(server.origin+'/') else None)
    # Only synthetic in-memory fixture files are held by this test instrumentation.
    # The production reader and the real loopback synthetic certificate remain in use.
    page.add_init_script("""
      window.qaReadQueue = [];
      const fileRead = File.prototype.arrayBuffer;
      File.prototype.arrayBuffer = function() {
        if (!this.name.startsWith('qa-')) return fileRead.call(this);
        const file = this;
        return new Promise((resolve,reject)=>window.qaReadQueue.push({
          name:file.name,finish:ok=>ok?fileRead.call(file).then(resolve,reject):reject(new Error('synthetic read failure'))
        }));
      };
      const originalFetch = window.fetch.bind(window);
      window.fetch = function(input, opts) {
        if(input !== '/example-cert.pem') return originalFetch(input,opts);
        return new Promise((resolve,reject)=>window.qaReadQueue.push({
          name:'qa-certificate',finish:ok=>ok?originalFetch(input,opts).then(resolve,reject):reject(new Error('synthetic certificate failure'))
        }));
      };
      window.qaRelease = async (name,ok)=>{
        const i=window.qaReadQueue.findIndex(v=>v.name===name);
        if(i<0)throw Error('missing test read');
        await window.qaReadQueue.splice(i,1)[0].finish(ok);
        await Promise.resolve();
        await Promise.resolve();
      };
    """)
    page.goto(server.origin+'/',wait_until='networkidle')
    expect(page.locator('#topStatus')).to_have_text('LOCAL SERVICE READY')
    def panel(mode):
        page.locator(f'[data-module="{mode}"]').click()
    def pause_file(name, payload):
        page.locator('#importFile').set_input_files({'name':name,'mimeType':'text/plain','buffer':payload.encode()})
        page.wait_for_function('(name)=>window.qaReadQueue.some(v=>v.name===name)',arg=name)
        expect(page.locator('#busy')).to_contain_text('Reading local evidence')
        expect(page.locator('#runAnalysis')).to_be_disabled()
    def release(name, ok=True):
        page.evaluate('([name,ok])=>window.qaRelease(name,ok)',[name,ok])
    def blank():
        expect(page.locator('#payload')).to_have_value('')
        expect(page.locator('#error')).to_be_hidden()
        expect(page.locator('#resultState')).to_have_text('AWAITING INPUT')
    try:
        page.locator('#scopeDomain').fill('example.test')
        pause_file('qa-current.txt','synthetic current evidence')
        release('qa-current.txt')
        expect(page.locator('#payload')).to_have_value('synthetic current evidence')
        expect(page.locator('#runAnalysis')).to_be_enabled()
        expect(page.locator('#busy')).to_have_text('Ready'); checks+=1

        pause_file('qa-switch.txt','synthetic stale evidence')
        panel('headers');release('qa-switch.txt');blank();checks+=1

        pause_file('qa-clear.txt','synthetic stale evidence')
        page.locator('#clearInput').click();release('qa-clear.txt');blank();checks+=1

        pause_file('qa-scope.txt','synthetic stale evidence')
        page.locator('#scopeDomain').fill('different.test');release('qa-scope.txt');blank()
        expect(page.locator('#authorized')).not_to_be_checked();checks+=1

        pause_file('qa-reset.txt','synthetic stale evidence')
        page.locator('#resetSession').click();release('qa-reset.txt');blank()
        expect(page.locator('#scopeDomain')).to_have_value('');checks+=1

        pause_file('qa-old.txt','synthetic outdated evidence');pause_file('qa-new.txt','synthetic replacement evidence')
        release('qa-new.txt');expect(page.locator('#payload')).to_have_value('synthetic replacement evidence')
        release('qa-old.txt',False);expect(page.locator('#payload')).to_have_value('synthetic replacement evidence')
        expect(page.locator('#error')).to_be_hidden();checks+=1

        page.locator('#importFile').set_input_files({'name':'oversized-synthetic.txt','mimeType':'text/plain','buffer':b'X'*65537})
        expect(page.locator('#payload')).to_have_value('')
        expect(page.locator('#error')).to_contain_text('exceeds 64 KiB')
        expect(page.locator('#busy')).to_have_text('Ready');checks+=1

        page.locator('#importFile').set_input_files({'name':'invalid-utf8-synthetic.txt','mimeType':'text/plain','buffer':b'\xff\xfe'})
        expect(page.locator('#error')).to_contain_text('Could not read selected local file')
        expect(page.locator('#payload')).to_have_value('')
        expect(page.locator('#busy')).to_have_text('Ready');checks+=1

        pause_file('qa-typed.txt','synthetic stale evidence')
        page.locator('#payload').fill('new synthetic draft')
        release('qa-typed.txt');expect(page.locator('#payload')).to_have_value('new synthetic draft');checks+=1

        pause_file('qa-demo.txt','synthetic stale evidence')
        page.locator('#loadExample').click();expected=page.locator('#payload').input_value()
        assert 'Authentication-Results' in expected
        release('qa-demo.txt');expect(page.locator('#payload')).to_have_value(expected);checks+=1

        panel('tls');page.locator('#loadExample').click()
        page.wait_for_function("window.qaReadQueue.some(v=>v.name==='qa-certificate')")
        expect(page.locator('#runAnalysis')).to_be_disabled()
        panel('domain');release('qa-certificate',False);blank();checks+=1

        panel('tls');page.locator('#loadExample').click()
        page.wait_for_function("window.qaReadQueue.some(v=>v.name==='qa-certificate')")
        release('qa-certificate');page.wait_for_function("document.getElementById('payload').value.includes('BEGIN CERTIFICATE')")
        expect(page.locator('#runAnalysis')).to_be_enabled();checks+=1

        panel('hash');page.locator('#hashDemo').click();page.locator('#authorized').check()
        page.locator('#runAnalysis').click();expect(page.locator('#resultState')).to_have_text('REVIEW COMPLETE')
        assert page.locator('#detailList').inner_text()
        page.locator('#expectedHash').fill('a'*64)
        expect(page.locator('#localDetails')).to_be_hidden()
        expect(page.locator('#resultState')).to_have_text('AWAITING INPUT');checks+=1
        page.locator('#scopeDomain').fill('another.test');expect(page.locator('#mRuns')).to_have_text('0')
        expect(page.locator('#expectedHash')).to_have_value('')
        expect(page.locator('#localDetails')).to_be_hidden()
        expect(page.locator('#authorized')).not_to_be_checked();checks+=1

        panel('domain');page.locator('#loadExample').click()
        sparse=json.dumps({'domain':'example.test','captured_on':'2025-01-01','dns':{}})
        page.locator('#payload').fill(sparse);page.locator('#authorized').check()
        def run():
            page.locator('#runAnalysis').click()
            expect(page.locator('#resultState')).to_have_text('REVIEW COMPLETE',timeout=8000)
        run()
        page.locator('#loadExample').click();run()
        panel('report')
        expect(page.locator('#historyStatus')).to_contain_text('2 retained / 30 capacity')
        expect(page.locator('.report-summary')).to_have_count(2)
        assert page.locator('.report-facts').count()==2
        report_text=page.locator('#reportList').inner_text()
        assert 'Not supplied' in report_text and 'Yes' in report_text and 'No' in report_text and 'EVIDENCE LIMITATIONS' in report_text.upper()
        assert 'example.test' not in report_text and '192.0.2.1' not in report_text
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
        page.locator('#reportView').scroll_into_view_if_needed()
        page.screenshot(path=str(SCREENSHOTS/'report-history-desktop.jpg'),full_page=False,quality=85)
        page.set_viewport_size({'width':390,'height':844})
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
        page.locator('#reportView').scroll_into_view_if_needed()
        page.screenshot(path=str(SCREENSHOTS/'report-history-mobile.jpg'),full_page=False,quality=85)
        page.set_viewport_size({'width':1440,'height':1000});checks+=1

        panel('domain');page.locator('#payload').fill(sparse)
        for _ in range(29):run()
        expect(page.locator('#mRuns')).to_have_text('30');panel('report')
        expect(page.locator('#historyStatus')).to_contain_text('30 retained / 30 capacity')
        expect(page.locator('#historyStatus')).to_contain_text('31 completed since history clear')
        expect(page.locator('#historyStatus')).to_contain_text('1 oldest discarded by limit')
        expect(page.locator('.report-summary')).to_have_count(30)
        expect(page.locator('.report-summary').first.locator('h3')).to_contain_text('2. Domain intelligence')
        expect(page.locator('.report-summary').last.locator('h3')).to_contain_text('31. Domain intelligence');checks+=1
        with TemporaryDirectory() as temp:
            for filename,button in [('report.json','#exportJson'),('report.html','#exportHtml')]:
                with page.expect_download() as dl:page.locator(button).click()
                path=Path(temp)/filename;dl.value.save_as(path)
                raw=path.read_text()
                assert 'example.test' not in raw and '192.0.2.1' not in raw and 'synthetic outdated' not in raw
                if filename.endswith('json'):
                    data=json.loads(raw);assert data['history']=={'limit':30,'retained_reviews':30,'completed_reviews_since_clear':31,'discarded_by_limit':1}
                    assert [r['sequence'] for r in data['reviews']]==list(range(2,32))
                    assert isinstance(data['reviews'][0]['facts']['hosting_evidence_present'],bool)
                    assert data['reviews'][1]['facts']['mx_count'] is None
                else:
                    assert '30 retained / 30 capacity' in raw and '31 completed since history clear' in raw
                    assert '1 oldest discarded by limit' in raw and '<dd>Not supplied</dd>' in raw
                    assert '<dd>Yes</dd>' in raw and '<dd>No</dd>' in raw and 'Evidence limitations' in raw
                checks+=1

        page.locator('#clearReports').click();expect(page.locator('#mRuns')).to_have_text('0')
        expect(page.locator('#historyStatus')).to_contain_text('0 completed since history clear')
        expect(page.locator('#exportJson')).to_be_disabled()
        panel('domain');page.locator('#payload').fill(sparse);run();panel('report')
        expect(page.locator('.report-summary').first.locator('h3')).to_contain_text('1. Domain intelligence');checks+=1
        page.locator('#scopeDomain').fill('different.test');expect(page.locator('#historyStatus')).to_contain_text('0 completed since history clear');checks+=1

        assert not errors and not external,(errors,external)
    finally:ctx.close()
    return checks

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
            checks+=input_isolation_and_history(b,s)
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
