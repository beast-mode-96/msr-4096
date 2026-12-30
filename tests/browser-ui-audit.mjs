import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
const port=18765,base='http://127.0.0.1:'+port;
const server=spawn('python3',['-m','http.server',String(port),'--bind','127.0.0.1'],{stdio:'ignore'});
let browser;
try{
  for(let i=0;i<100;i++){try{if((await fetch(base)).ok)break;}catch{}await new Promise(r=>setTimeout(r,50));}
  browser=await chromium.launch({headless:true});
  for(const width of [360,1280]){
    const page=await browser.newPage({viewport:{width,height:900},serviceWorkers:'block',acceptDownloads:true});
    const errors=[];page.on('pageerror',e=>errors.push(e.message));

    await page.route('**/*',route=>route.request().url().startsWith(base)?route.continue():route.abort());
    await page.goto(base+'/projects.html');
    assert.equal(await page.locator('#project-grid .card:visible').count(),20);
    await page.getByRole('button',{name:'Security · 8'}).click();
    assert.equal(await page.locator('#project-grid .card:visible').count(),8);
    assert.equal(await page.getByRole('button',{name:'Security · 8'}).getAttribute('aria-pressed'),'true');
    await page.getByRole('searchbox',{name:'Search products'}).fill('vault');
    assert.equal(await page.locator('#project-grid .card:visible').count(),2);
    await page.getByRole('searchbox',{name:'Search products'}).fill('zzzz');
    assert.equal(await page.locator('#project-empty').isVisible(),true);
    await page.getByRole('button',{name:'Clear search'}).click();
    assert.equal(await page.locator('#project-grid .card:visible').count(),8);
    await page.getByRole('button',{name:'All 20'}).click();
    assert.equal(await page.locator('#project-grid .card:visible').count(),20);
    assert.equal(await page.getByText('96 Dropoo',{exact:true}).count(),0);
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    await page.screenshot({path:'frontend-projects-'+width+'.png',fullPage:true});
    assert.deepEqual(errors,[]);
    await page.close();
  }
  console.log('Mobile and desktop UI checks passed');
}finally{if(browser)await browser.close();server.kill();}
