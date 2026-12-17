from __future__ import annotations

import json
import re
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parents[3]; OUT=ROOT/'reports/gui-browser-qa/evidence'; sys.path.insert(0,str(ROOT)); BASE='http://127.0.0.1:5001'
console=[]; requests=[]; responses=[]; failures=[]; route_interruptions=[]; scenarios=[]
viewports=[('desktop-1440x900',1440,900),('laptop-1280x800',1280,800),('tablet-768x1024',768,1024),('mobile-390x844',390,844)]
def hooks(page):
 page.on('console',lambda m:console.append({'type':m.type,'text':m.text[:350]})); page.on('pageerror',lambda e:console.append({'type':'pageerror','text':str(e)[:350]}))
 page.on('request',lambda r:requests.append({'method':r.method,'origin':urlsplit(r.url).netloc,'path':urlsplit(r.url).path,'type':r.resource_type}))
 page.on('response',lambda r:responses.append({'origin':urlsplit(r.url).netloc,'path':urlsplit(r.url).path,'status':r.status}))
 page.on('requestfailed',lambda r:failures.append({'origin':urlsplit(r.url).netloc,'path':urlsplit(r.url).path,'failure':(r.failure or 'unknown')[:160]}))
def shot(page,name,full=True):
 loc=page.locator('.cve-information p').filter(has_text='Source file/endpoint:'); masks=[loc] if loc.count() else []
 page.screenshot(path=str(OUT/name),full_page=full,animations='disabled',mask=masks,mask_color='#ffffff')
def post(page):
 with page.expect_response(lambda r:r.request.method=='POST' and urlsplit(r.url).path=='/analyze',timeout=120000) as x: page.get_by_role('button',name='Analyze',exact=True).click()
 r=x.value; page.wait_for_function("()=>{let b=document.querySelector('#analyze-submit'),s=document.querySelector('#request-status');return b&&!b.disabled&&s&&!s.textContent.trim()}",timeout=120000); return r
def cve(page,value):
 page.get_by_label('CVE ID').fill(value); return post(page)
def record(page,sid,response,started=None):
 text=page.locator('body').inner_text(); direct=page.locator('.exploitdb-direct').get_attribute('data-status') if page.locator('.exploitdb-direct').count() else None; sem=page.locator('.exploitdb-semantic').get_attribute('data-status') if page.locator('.exploitdb-semantic').count() else None
 pathline=next((x for x in text.splitlines() if 'Source file/endpoint:' in x),'')
 obj={'id':sid,'http_status':response.status if response else None,'duration_seconds':round(time.monotonic()-started,3) if started else None,'record_kind':next((x for x in ['LOCAL BENCHMARK RECORD','SAMPLE / FAKE DATA','UNVERIFIED DESCRIPTION'] if x in text),'none'),'direct_exploitdb_status':direct,'semantic_exploitdb_status':sem,'error_codes':[x for x in ['INVALID_CVE_ID','NOT_IN_LOCAL_DATASET','SOURCE_UNAVAILABLE','INSUFFICIENT_DESCRIPTION'] if x in text],'scores_disclaimed':('not a probability' in text),'verification_disclaimed':('not verified exploits' in text or 'is_verified_exploit false' in text),'generation_section_visible':page.locator('.generation-status').count()>0,'reference_only_text':('Reference-only mode' in text or 'reference-only' in text.lower()),'generated_flow_heading':('Generated flow (' in text),'source_file_label_present':bool(pathline),'absolute_source_path_visible':bool(re.search(r'Source file/endpoint:\s*[^\n]*[A-Za-z]:\\',pathline)),'input_cve':page.locator('#cve_id').input_value() if page.locator('#cve_id').count() else ''}
 scenarios.append(obj); return obj
def save(name,obj): (OUT/name).write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
with sync_playwright() as p:
 browser=p.chromium.launch(headless=True); context=browser.new_context(viewport={'width':1440,'height':900},device_scale_factor=1); page=context.new_page(); hooks(page)
 start=time.monotonic(); page.goto(BASE,wait_until='networkidle',timeout=30000); shot(page,'C01-initial-desktop-1440x900.png')
 favicon_status=next((item['status'] for item in responses if item['path']=='/static/favicon.svg'),None)
 initial={'id':'C-01','title':page.title(),'heading':page.get_by_role('heading',level=1).inner_text(),'cve_label':page.get_by_label('CVE ID').count(),'description_label':page.get_by_label('Or paste a vulnerability description').count(),'analyze_button':page.get_by_role('button',name='Analyze',exact=True).count(),'result_or_error':page.locator('.result,.panel.error').count()>0,'favicon_status':favicon_status,'duration_seconds':round(time.monotonic()-start,3),'external_requests':[x for x in requests if x['origin']!='127.0.0.1:5001']}
 scenarios.append({'id':'C-01','pass':initial['cve_label']==1 and initial['description_label']==1 and initial['analyze_button']==1 and not initial['result_or_error'] and favicon_status in {None,200,304},'details':initial})
 page.keyboard.press('Tab'); skip=page.evaluate("()=>({text:document.activeElement?.innerText,href:document.activeElement?.getAttribute('href'),outline:getComputedStyle(document.activeElement).outlineStyle})")
 if skip.get('href')=='#main-content': page.keyboard.press('Enter')
 view_results=[]
 for label,w,h in viewports:
  page.set_viewport_size({'width':w,'height':h}); page.goto(BASE,wait_until='networkidle',timeout=30000)
  d=page.evaluate('()=>({width:document.documentElement.scrollWidth,height:document.documentElement.scrollHeight,bodyWidth:document.body.scrollWidth})'); view_results.append({'viewport':label,'width':w,'height':h,**d,'horizontal_overflow':d['width']>w or d['bodyWidth']>w})
  if label!='desktop-1440x900': page.screenshot(path=str(OUT/f'C01-initial-{label}.png'),full_page=True)
 page.set_viewport_size({'width':1440,'height':900})
 for sid,value,name in [('C-02','CVE-2021-44228','C02-log4shell-desktop-1440x900.png'),('C-03','CVE-2017-5638','C03-struts-desktop-1440x900.png'),('C-04','CVE-2022-22965','C04-spring4shell-desktop-1440x900.png')]:
  st=time.monotonic(); resp=cve(page,value); item=record(page,sid,resp,st); shot(page,name)
  if sid=='C-02':
   result_view_results=[]
   for label,w,h in viewports:
    page.set_viewport_size({'width':w,'height':h}); d=page.evaluate('()=>({width:document.documentElement.scrollWidth,height:document.documentElement.scrollHeight,bodyWidth:document.body.scrollWidth})'); result_view_results.append({'viewport':label,'width':w,'height':h,**d,'horizontal_overflow':d['width']>w or d['bodyWidth']>w}); shot(page,f'C02-log4shell-{label}.png')
   item['responsive_viewports']=result_view_results
   item['responsive_viewports_pass']=all(not result['horizontal_overflow'] for result in result_view_results)
   page.set_viewport_size({'width':1440,'height':900}); shot(page,'C08-generation-reference-only-desktop-1440x900.png'); g=page.locator('.generation-status').inner_text(); generated='Generated flow (' in page.locator('body').inner_text(); scenarios.append({'id':'C-08','generation_status':g.splitlines()[0] if g else 'not shown','reference_only_explained':'Reference-only mode' in g,'generated_flow_claimed':generated,'pass':bool(g) and 'unavailable' in g.lower() and 'Reference-only mode' in g and not generated})
 for sid,value,name,expected in [('C-05','CVE-2099-12345','C05-unknown-cve-desktop-1440x900.png','NOT_IN_LOCAL_DATASET'),('C-06','NOT-A-CVE','C06-invalid-cve-desktop-1440x900.png','INVALID_CVE_ID')]:
  st=time.monotonic(); resp=cve(page,value); item=record(page,sid,resp,st); shot(page,name); item['expected_error_code']=expected; item['expected_code_found']=expected in page.locator('body').inner_text(); item['pass']=resp.status==200 and item['expected_code_found'] and item['input_cve']==value
 description=('A web application has an administrative endpoint that may be accessible without the expected authorization check. '*6).strip(); page.get_by_label('CVE ID').fill(''); page.get_by_label('Or paste a vulnerability description').fill(description)
 st=time.monotonic(); resp=post(page); page.wait_for_function("()=>document.querySelector('.result')?.innerText.includes('Description-only input')",timeout=120000); item=record(page,'C-07',resp,st); shot(page,'C07-description-only-desktop-1440x900.png'); item['description_length']=len(description); item['pass']=resp.status==200 and 'UNVERIFIED DESCRIPTION' in page.locator('body').inner_text() and page.locator('#cve_id').input_value()=='' and page.locator('#description').input_value()==description
 st=time.monotonic(); resp=cve(page,'CVE-2024-0001'); item=record(page,'C-09',resp,st); shot(page,'C09-exploitdb-no-match-sample-fake-desktop-1440x900.png'); item['pass']=resp.status==200 and 'SAMPLE / FAKE DATA' in page.locator('body').inner_text() and item['direct_exploitdb_status']=='NO_MATCH'; item['scope_note']='Local fake sample fixture, labeled as not a real CVE record.'
 # C-11: delay fetch inside this browser page; the single resulting request is local.
 page.goto(BASE,wait_until='networkidle'); page.evaluate("() => { window.__nativeFetch=window.fetch.bind(window); window.__fetchCalls=0; window.fetch=(...a)=>{window.__fetchCalls++;return new Promise((resolve,reject)=>setTimeout(()=>window.__nativeFetch(...a).then(resolve,reject),1500));}; }")
 page.get_by_label('CVE ID').fill('CVE-2024-0001'); page.get_by_role('button',name='Analyze',exact=True).click(no_wait_after=True)
 page.wait_for_function("()=>document.querySelector('#analyze-submit')?.disabled&&document.querySelector('#request-status')?.textContent.includes('Analyzing')",timeout=5000)
 pending=page.evaluate("()=>({disabled:document.querySelector('#analyze-submit').disabled,busy:document.querySelector('#analyze-submit').getAttribute('aria-busy'),status:document.querySelector('#request-status').textContent})")
 page.locator('#analyze-form').evaluate('(f)=>f.requestSubmit()'); duplicate=page.locator('#request-status').inner_text(); page.screenshot(path=str(OUT/'C11-repeated-submit-pending-desktop-1440x900.png'),full_page=True,animations='disabled')
 page.wait_for_function("()=>!document.querySelector('#analyze-submit')?.disabled&&document.querySelector('.result')?.innerText.includes('CVE-2024-0001')",timeout=30000); count=page.evaluate('()=>window.__fetchCalls'); page.evaluate('()=>{window.fetch=window.__nativeFetch}'); st=time.monotonic(); resp=cve(page,'CVE-2021-44228'); item=record(page,'C-11',resp,st); shot(page,'C11-repeated-submit-second-result-desktop-1440x900.png'); item['pending_state']=pending; item['duplicate_submit_status']=duplicate; item['first_fetch_count']=count; item['pass']=count==1 and pending['disabled'] and pending['busy']=='true' and 'already running' in duplicate.lower() and resp.status==200 and 'CVE-2021-44228' in page.locator('body').inner_text() and 'CVE-2024-0001' not in page.locator('.result').inner_text()
 # C-12: a bounded delay on the loopback POST exercises the UI AbortController.
 page.goto(BASE,wait_until='networkidle'); page.locator('#analyze-form').evaluate("f=>f.setAttribute('data-timeout-ms','800')")
 def delayed_local_post(route):
  time.sleep(2.5)
  try:
   route.continue_()
  except PlaywrightError as exc:
   route_interruptions.append(str(exc).splitlines()[0][:200])
 page.route('**/analyze',delayed_local_post)
 st=time.monotonic(); page.get_by_label('CVE ID').fill('CVE-2021-44228'); page.get_by_role('button',name='Analyze',exact=True).click(no_wait_after=True); page.wait_for_function("()=>document.querySelector('#request-status')?.textContent.includes('Request timed out')",timeout=6000)
 timeout_text=page.locator('#request-status').inner_text(); after=page.evaluate("()=>({disabled:document.querySelector('#analyze-submit').disabled,busy:document.querySelector('#analyze-submit').getAttribute('aria-busy'),cve:document.querySelector('#cve_id').value})"); page.screenshot(path=str(OUT/'C12-request-timeout-desktop-1440x900.png'),full_page=True,animations='disabled'); page.unroute_all()
 resp=cve(page,'CVE-2021-44228'); item=record(page,'C-12',resp,st); item['timeout_message']=timeout_text; item['after_timeout']=after; item['pass']='timed out' in timeout_text.lower() and not after['disabled'] and after['busy']=='false' and after['cve']=='CVE-2021-44228' and resp.status==200; shot(page,'C12-retry-success-desktop-1440x900.png')
 # Actual browser accessibility observations, no screen reader claim.
 page.goto(BASE,wait_until='networkidle'); headings=page.locator('h1,h2,h3,h4,h5,h6').evaluate_all('(es)=>es.map(e=>({level:+e.tagName.slice(1),text:e.innerText.trim()}))'); landmarks=page.evaluate("()=>({main:document.querySelectorAll('main').length,header:document.querySelectorAll('header').length,nav:document.querySelectorAll('nav').length,skip:!!document.querySelector('.skip-link'),skipTarget:!!document.querySelector('#main-content'),title:document.title})"); labels={'cve':page.get_by_label('CVE ID').count(),'description':page.get_by_label('Or paste a vulnerability description').count(),'analyze':page.get_by_role('button',name='Analyze',exact=True).count()}; colors=page.evaluate("()=>['body','.hint','#analyze-submit','.badge-benchmark'].map(s=>{let e=document.querySelector(s);if(!e)return {selector:s,found:false};let c=getComputedStyle(e);return {selector:s,color:c.color,background:c.backgroundColor,outline:c.outline}})")
 accessibility={'heading_hierarchy':headings,'landmarks':landmarks,'accessible_names':labels,'first_tab_focus':skip,'computed_colors':colors,'screen_reader_used':False}
 # C-10: isolated source-url fixture is rendered by this real Chromium, no dataset changes.
 import urllib.request

 from gui.app import create_app
 with tempfile.TemporaryDirectory(prefix='v2a-d2-source-url-') as temp:
  fixture=Path(temp)/'technique-map.jsonl'; base=json.loads(urllib.request.urlopen(BASE+'/api/analyze?cve_id=CVE-2021-44228',timeout=30).read()); techniques=[]
  for ph in base.get('reference_flow',[]):
   for stp in ph.get('steps',[]):
    for t in stp.get('techniques',[]):
     if t.get('text') and t['text'] not in techniques: techniques.append(t['text'])
  urls=['javascript:alert(1)','data:text/html,<b>blocked</b>','file:///etc/passwd','//example.com/path','https://example.com/d2-fixture?x=1#section','vbscript:msgbox(1)','/relative/path']; rows=[{'technique':t,'exploit_id':f'EDB-D2-{i+1:02d}','description':'D.2 inert source metadata fixture','exploit_code_snippet':'D2_RAW_SNIPPET_SENTINEL_WITHHELD','exploit_code_source_url':urls[i]} for i,t in enumerate(techniques[:len(urls)])]
  fixture.write_text(''.join(json.dumps(r,ensure_ascii=False)+'\n' for r in rows),encoding='utf-8'); fixture_app=create_app(technique_map_path=fixture,enable_nvd_lookup=False,enable_generation=False); html=fixture_app.test_client().post('/analyze',data={'cve_id':'CVE-2021-44228'}).get_data(as_text=True); raw_absent=all(u not in html for u in (urls[:4]+urls[5:]));   fp=context.new_page(); hooks(fp); html=html.replace('<head>','<head><base href="http://127.0.0.1:5001/">',1); fp.set_content(html,wait_until='networkidle'); links=fp.locator('.exploit-code a[href]').evaluate_all('(es)=>es.map(a=>({href:a.getAttribute("href"),rel:a.getAttribute("rel"),text:a.innerText}))'); fallback=fp.locator('.exploit-code').filter(has_text='Source link unavailable').count(); raw_visible='D2_RAW_SNIPPET_SENTINEL_WITHHELD' in fp.locator('body').inner_text(); unsafe=any(urlsplit(x['href']).scheme.lower() not in {'http','https'} for x in links); safe=any(x['href']=='https://example.com/d2-fixture?x=1#section' and x['rel']=='noopener noreferrer' for x in links); c10={'id':'C-10','fixture_rows':len(rows),'available_reference_techniques':len(techniques),'clickable_links':len(links),'neutral_fallbacks':fallback,'unsafe_href':unsafe,'safe_http_link_present':safe,'raw_snippet_visible':raw_visible,'unsafe_fixture_urls_absent_from_rendered_server_html':raw_absent,'result':'PASS' if rows and not unsafe and safe and not raw_visible and raw_absent else 'PARTIAL'}; scenarios.append(c10); fp.screenshot(path=str(OUT/'C10-invalid-source-url-fixture-desktop-1440x900.png'),full_page=True,animations='disabled'); save('C10-dom-evidence.json',{'scenario':'C-10','summary':c10,'links':links,'invalid_values_were_not_navigated':True,'fixture_was_temporary':True}); fp.close()
 save('browser-rehearsal-summary.json',{'browser':'Chromium via Playwright Python','browser_version':browser.version,'playwright_python':'1.65.1','headless':True,'base_url':BASE,'initial':initial,'responsive_viewports':view_results,'accessibility_observations':accessibility,'scenarios':scenarios,'requests':requests,'responses':responses,'failed_requests':failures,'route_interruptions':route_interruptions,'console_messages':console,'external_request_count':sum(x['origin']!='127.0.0.1:5001' for x in requests),'notes':['C-10 uses isolated Flask test-client fixture HTML rendered by the real Chromium session; source data unchanged.','C-12 shortens only a browser DOM timeout attribute and delays one loopback POST through Playwright routing; retry uses the local server.','Screenshots mask the source-file URI paragraph when present.','CSS viewport emulation, not physical device testing; no screen reader used.']}); save('browser-console-network.json',{'console_messages':console,'failed_requests':failures,'route_interruptions':route_interruptions,'requests':requests,'responses':responses}); save('accessibility-dom-observations.json',accessibility)
 print(json.dumps({'browser_version':browser.version,'scenarios':[{k:v for k,v in x.items() if k in {'id','pass','result','http_status','record_kind','direct_exploitdb_status','semantic_exploitdb_status','expected_code_found'}} for x in scenarios],'viewport_overflow':view_results,'external_request_count':sum(x['origin']!='127.0.0.1:5001' for x in requests),'console_errors':[x for x in console if x['type'] in {'error','pageerror'}]},indent=2,ensure_ascii=False)); context.close(); browser.close()
