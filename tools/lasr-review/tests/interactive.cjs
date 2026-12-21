// CI-only exercise of the built app. Synthetic inputs only, no network or service.
const fs = require('node:fs');
const path = require('node:path');
const {pathToFileURL} = require('node:url');

const [work, source] = process.argv.slice(2);
const app = fs.readFileSync(source,'utf8');
const probe = path.join(work,'interactive-test.html');
const sample = fs.readFileSync('examples/graded.json','utf8');
const report = fs.readFileSync(path.join(work,'private.json'),'utf8');
const {spawn} = require('node:child_process');

async function exercise(sample, report) {
  function check(condition, name) { if(!condition) throw Error(name); }
  function bounds() {
    check(document.documentElement.scrollWidth <= window.innerWidth + 1, 'page width');
    check(!document.body.innerText.includes('NaN'),'invalid number');
  }
  function click(s) { document.querySelector(s).click(); }
  const file = text => new File([text], 'fixture.json', {type:'application/json'});
  try {
    check(stats.planned===24 && demoMode,'sample');
    bounds();
    check($('#outcome').getBoundingClientRect().width>=120,'filter width');
    check(!document.body.innerText.includes('1 errors excluded'),'singular label');
    $('.hub[data-status=failed]').dispatchEvent(new MouseEvent('click',{bubbles:true}));
    check(document.querySelectorAll('tbody tr').length===4,'filter');
    $('#search').value='REV-003';
    $('#search').dispatchEvent(new Event('input',{bubbles:true}));
    check(document.querySelectorAll('tbody tr').length===1,'search');
    const rowButton=document.querySelector('tbody button');
    rowButton.focus();
    rowButton.click();
    check($('#detail').open && $('#detailtitle').textContent==='REV-003','detail');
    check(document.activeElement===$('#detail [data-focus="detail:close"]'),'dialog focus');
    click('[data-action=close]');
    check(document.activeElement===rowButton,'dialog focus restore');
    click('[data-page=overview]');
    const point=document.querySelector('.pt');
    point.focus();
    point.dispatchEvent(new MouseEvent('click',{bubbles:true}));
    check($('#detail').open || !!$('#inspector [data-action=dismiss]'),'map');
    if($('#detail').open){
      check(document.activeElement===$('#detail [data-focus="detail:close"]'),'map dialog focus');
      click('[data-action=close]');
      check(document.activeElement===point,'map dialog restore');
    }else{
      const dismiss=$('#inspector [data-focus="inspector:dismiss"]');
      check(document.activeElement===dismiss,'map inspector focus');
      dismiss.click();
      check(document.activeElement===point,'map dismiss restore');
    }
    const modeButton=document.querySelector('[data-mode=usage]');
    modeButton.focus();
    modeButton.click();
    check($('.figure').innerText.includes('Input tokens'),'graph toggle');
    check(document.activeElement===document.querySelector('[data-mode=usage]'),'mode focus');
    const transfer=new DataTransfer();
    transfer.items.add(file(sample));
    Object.defineProperty($('#picker'),'files',{value:transfer.files});
    await $('#picker').onchange({target:$('#picker')});
    check(!demoMode && stats.planned===6 && stats.counts.missing===1,'load');
    check(stats.f1==='50.0%' && stats.retrieval_recall==='60.0%' &&
          stats.mean_tokens===90 && stats.mean_microusd===500,'metrics');
    check(!$('private-note') && $('tbody').innerText.includes('<private-note>'),'escape');
    for(const name of ['metrics','usage','cases','overview']) {
      const navButton=document.querySelector('[data-page='+name+']');
      if(navButton.getClientRects().length){
        navButton.focus();
        navButton.click();
        bounds();
        check(document.activeElement===document.querySelector('[data-page='+name+']'),'nav focus');
      }else{
        navButton.click();
        bounds();
      }
    }
    const nextPage=document.querySelector('.pag [data-focus="pager:next"]');
    if(nextPage && !nextPage.disabled){
      nextPage.focus();
      nextPage.click();
      check(document.activeElement && !!document.activeElement.closest('.pag'),'pager focus');
      click('[data-page=overview]');
    }
    let downloaded;
    HTMLAnchorElement.prototype.click=function(){downloaded=this.download};
    const create=URL.createObjectURL.bind(URL);
    let blob;
    URL.createObjectURL=b=>{blob=b;return create(b)};
    click('[data-action=export]');
    click('[data-action=download]');
    const result=await blob.text();
    check(downloaded==='LASR-summary.json' && !result.includes('private-note') &&
          JSON.parse(result).planned===6,'aggregate export');
    for(const bad of ['{"family":"Defense","family":"Defense","planned_case_ids":["x"],"results":[]}', 'not JSON', '{"results":[]}']){
      await openFile(file(bad));
      check(!$('#notice').hidden && stats.planned===6,'failed import preserves data');
    }
    click('[data-page=history]');
    check(document.querySelectorAll('[data-record]').length===6,'history count');
    click('[data-record="0"]');
    check($('#detailtitle').textContent==='Import rejected','history detail');
    click('[data-action=close]');
    await openFile(file(report));
    check(page==='file' && $('pre').innerText.includes('[REDACTED]') &&
          !$('pre').innerText.includes('SYNTHETIC_ONLY'),'report');
    bounds();
    click('[data-action=clear]');
    click('[data-action=sample]');
    check(snapshots.length===1 && stats.planned===24 && demoMode && !window.document.querySelector('pre'),'reset');
    document.body.setAttribute('data-check','passed');
  } catch(error) {
    document.body.setAttribute('data-check','failed '+error.message);
  }
}
fs.writeFileSync(probe,app.replace('</body>',()=>'<script>window.addEventListener("load",()=>('+exercise.toString()+')('+
  JSON.stringify(sample).replaceAll('<','\\u003c')+','+
  JSON.stringify(report).replaceAll('<','\\u003c')+'))</script></body>'));
fs.mkdirSync('ui-checks',{recursive:true});
// File reads and Blob downloads complete outside Chrome's virtual clock.
// Use WebDriver against our synthetic test page and wait for an explicit verdict.
async function run(){
  const driver=spawn("chromedriver",["--port=9515"],{stdio:"inherit"});
  const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
  let id;
  async function call(route, data, method=data?'POST':'GET') {
    const response=await fetch("http://127.0.0.1:9515"+route,{
      method, headers:{'Content-Type':'application/json'},
      body:data?JSON.stringify(data):undefined,
      signal:AbortSignal.timeout(15000)
    });
    const obj=await response.json();
    if (!response.ok) throw Error(obj.value.message);
    return obj.value;
  }
  try{
    for(let i=0;i<50;i++){
      try{await call('/status');break}catch(e){if(i===49)throw e;await pause(100)}
    }
    const session=await call('/session',{capabilities:{alwaysMatch:{
      browserName:'chrome',
      'goog:chromeOptions':{args:['--headless','--disable-gpu','--disable-background-networking','--hide-scrollbars']}
    }}});
    id=session.sessionId;
    const post=(route,data)=>call('/session/'+id+route,data);
    const read=script=>post('/execute/sync',{script,args:[]});
    for(const [width,height] of [[390,1500],[1440,1030]]){
      await post('/goog/cdp/execute',{cmd:'Emulation.setDeviceMetricsOverride',
        params:{width,height,deviceScaleFactor:1,mobile:width<600}});
      await post('/url',{url:pathToFileURL(probe).href});
      let verdict;
      for(let i=0;i<120;i++){
        verdict=await read("return document.body.getAttribute('data-check')");
        if(verdict)break;
        await pause(100);
      }
      if(verdict!=='passed')throw Error('UI check '+width+' '+verdict+' '+await read("return document.body.innerText.slice(0,140)"));
      console.log('Interactive review OK at '+width+'px');
      await post('/url',{url:pathToFileURL(source).href});
      if(!await read("return !!document.querySelector('.plot') && window.innerWidth==="+width))throw Error('unexpected app viewport');
      const png=await call('/session/'+id+'/screenshot');
      fs.writeFileSync('ui-checks/overview-'+width+'.png',Buffer.from(png,'base64'));
    }
  }finally{
    if(id)await call('/session/'+id,undefined,'DELETE').catch(()=>{});
    driver.kill();
  }
}
run().catch(e=>{console.error(e);process.exitCode=1});
