// CI-only exercise of the built app. Synthetic inputs only, no network or service.
const fs = require('node:fs');
const path = require('node:path');
const {pathToFileURL} = require('node:url');
const {execFileSync} = require('node:child_process');
const [work, source] = process.argv.slice(2);
const app = fs.readFileSync(source,'utf8');
const probe = path.join(work,'interactive-test.html');
const sample = fs.readFileSync('examples/graded.json','utf8');
const report = fs.readFileSync(path.join(work,'private.json'),'utf8');
const chrome = (file, width, height, options) => execFileSync('google-chrome', [
  '--headless','--disable-background-networking','--disable-gpu','--hide-scrollbars',
  '--user-data-dir='+path.join(work,'chrome-ui'), '--window-size='+width+','+height,
  ...options, pathToFileURL(file).href
], {encoding:'utf8',timeout:30000,maxBuffer:1024*1024*2});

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
    click('[data-status=failed]');
    check(document.querySelectorAll('tbody tr').length===4,'filter');
    $('#search').value='REV-003';
    $('#search').dispatchEvent(new Event('input',{bubbles:true}));
    check(document.querySelectorAll('tbody tr').length===1,'search');
    click('tbody button');
    check($('#detail').open && $('#detailtitle').textContent==='REV-003','detail');
    click('[data-action=close]');
    click('[data-page=overview]');
    document.querySelector('.pt').dispatchEvent(new MouseEvent('click',{bubbles:true}));
    check($('#detail').open || !!$('#inspector [data-action=dismiss]'),'map');
    if($('#detail').open)$('#detail').close();
    click('[data-mode=usage]');
    check($('.figure').innerText.includes('Input tokens'),'graph toggle');
    const transfer=new DataTransfer();
    transfer.items.add(file(sample));
    Object.defineProperty($('#picker'),'files',{value:transfer.files});
    await $('#picker').onchange({target:$('#picker')});
    check(!demoMode && stats.planned===6 && stats.counts.missing===1,'load');
    check(stats.f1==='50.0%' && stats.retrieval_recall==='60.0%' &&
          stats.mean_tokens===90 && stats.mean_microusd===500,'metrics');
    check(!$('private-note') && $('tbody').innerText.includes('<private-note>'),'escape');
    for(const name of ['metrics','usage','cases','overview']) {
      click('[data-page='+name+']');
      bounds();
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
for (const [width,height] of [[390,1500],[1440,1030]]) {
  const dom=chrome(probe,width,height,['--virtual-time-budget=3000','--dump-dom']);
  if(!dom.includes('data-check="passed"')) throw Error('UI check '+width+' '+dom.match(/<body[^>]*>/)?.[0]);
  console.log('Interactive review OK at '+width+'px');
  chrome(source,width,height,['--screenshot='+path.resolve('ui-checks/overview-'+width+'.png')]);
}
