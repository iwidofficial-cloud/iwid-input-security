/** Exercise only the bundled loopback demo in a fresh, headless test context. */
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
import {once} from 'node:events';
import assert from 'node:assert/strict';
import {chromium} from 'playwright-core';

const server=spawn(process.env.PYTHON || 'python',['-B','demo.py','--seconds','150'], {
  cwd:new URL('.',import.meta.url), windowsHide:true, stdio:['ignore','pipe','inherit']
});
const lines=createInterface({input:server.stdout});
let browser;
try {
  const [url]=await once(lines,'line',{signal:AbortSignal.timeout(15000)});
  assert.match(url,/^http:\/\/127\.0\.0\.1:[0-9]+\/$/);
  browser=await chromium.launch({headless:true});
  console.log('Chromium',browser.version());
  for (const [width,height] of [[1280,820],[320,710]]) {
    const context=await browser.newContext({viewport:{width,height}, serviceWorkers:'block'});
    const page=await context.newPage();
    page.setDefaultTimeout(7000);
    const errors=[];
    let sent=0, dropLookup=false,lookups=0;
    page.on('pageerror',e=>errors.push(e.name));
    await context.route('**/*',async route=>{
      const req=route.request();
      if (!/^http:\/\/127\.0\.0\.1:[0-9]+\//.test(req.url())) {
        errors.push('non-loopback request');
        return route.abort();
      }
      if (req.method()==='POST') {
        const body=req.postDataJSON();
        if(body.reconcile){
          lookups++;
          if(dropLookup)return route.abort();
        }
        if (body.reply) {
          sent++;
          assert.deepEqual(Object.keys(body).sort(),body.review?['reply','review','run']:['reply','run']);
          if(body.review)assert.equal(body.review.length,134);
          assert.equal(body.reply.length,285);
          assert.equal(body.reply.split('.')[0],'KR2');
          assert.equal(body.reply.includes('IWID-DEMO-FIELD'),false);
        }
      }
      await route.continue();
    });
    await page.goto(url);
    assert.ok((await page.title()).startsWith('IWID Input Security'));
    assert.equal((await page.locator('.desk .brand').textContent()).replace(/\s+/g,' '),'IWID Input Security');
    const phone=page.frameLocator('iframe');
    const status=async name=>page.getByText(name,{exact:true}).waitFor({state:'visible'});
    const press=async name=>phone.getByRole('button',{name,exact:true}).click();
    const sizes=async()=>{
      for(const frame of page.frames()){
        const fits=await frame.evaluate(()=>document.documentElement.scrollWidth<=innerWidth);
        assert.ok(fits,'horizontal overflow at '+width);
      }
    };
    for(const [mode,outcome] of [
      ['normal','승인 완료 · 모의 기록 1건'], ['account','거래 불일치 · 서명 중단'],
      ['amount','거래 불일치 · 서명 중단'], ['revoked','기기 등록 해제 · 거절'],
      ['repeat','첫 제출만 승인 · 중복 거절'], ['normal','사용자 취소'],
      ['keypad','암호화 입력 확인 · 승인 완료'], ['keypad','시험 문구 불일치 · 거절'],
      ['keypad','사용자 취소'], ['recover','재제출 없이 승인 확인'], ['recover','결과 미확인 · 재제출 중단'],
      ['dual','두 기기 확인 · 한 건 승인'], ['dual','사용자 취소'], ['dual','거래 불일치 · 서명 중단']
    ]){
      dropLookup=outcome.includes('결과 미확인');
      const previousLookups=lookups;
      if(await page.locator('#scenario').inputValue()!==mode)
        await page.getByRole('combobox').selectOption(mode);
      else if(mode==='keypad'||mode==='dual'||mode==='recover')await page.getByRole('button',{name:'새 요청'}).click();
      await status('휴대폰 입력 대기');
      await sizes();
      const before=sent;
      for(const digit of ['2','5','8','한 자리 지우기','0','000','요청과 대조'])await press(digit);
      const mismatch=mode==='account'||mode==='amount';
      if(!mismatch) {
        await status('휴대폰에서 세부 내용 확인');
        await phone.locator('#details').getByText('DEMO-A-0417',{exact:true}).waitFor();
        await sizes();
        if(mode==='dual'){
          await press('250,000원 모의 서명');await status('두 번째 기기 · 금액 재입력');
          assert.equal(sent,before);assert.equal(await phone.locator('#amount').innerText(),'0원');
          for(const digit of ['2',outcome.includes('불일치')?'4':'5','0','000','요청과 대조'])await press(digit);
          if(!outcome.includes('불일치')){
            await status('휴대폰에서 세부 내용 확인');
            await press(outcome==='사용자 취소'?'취소':'250,000원 교차 서명');
          }
        }else if(mode==='keypad'){
          await press('250,000원 확인 후 시험 입력');
          await status('모의 키패드 입력 대기');
          await sizes();
          const sample=await phone.locator('#sample').innerText();
          assert.match(sample,/^[A-F]{4}$/);
          assert.equal(await phone.locator('#send').isDisabled(),true);
          await press('A');await press('다시 입력');
          if(outcome==='사용자 취소')await press('입력 취소');
          else {
            const value=outcome.includes('불일치')?(sample[0]==='A'?'B':'A')+sample.slice(1):sample;
            for(const ch of value)await press(ch);
            assert.equal(await phone.locator('#mask').innerText(),'●●●●');
            await press('암호화하고 서명');
          }
        }else await press(outcome==='사용자 취소'?'취소':'250,000원 모의 서명');
      }
      await status(outcome);
      assert.equal(lookups-previousLookups,mode==='recover'?1:0);
      assert.equal(await phone.locator('#sample').textContent(),'');
      assert.equal(await phone.locator('#mask').textContent(),'');
      assert.equal(sent-before,mismatch||outcome.includes('거래 불일치')||outcome==='사용자 취소'?0:1);
      await sizes();
      console.log(width,mode,outcome);
    }
    await page.getByRole('button',{name:'새 요청'}).click();
    await status('휴대폰 입력 대기');
    assert.equal(await phone.locator('#amount').innerText(),'0원');
    assert.deepEqual(errors,[]);
    await context.close();
  }
} finally {
  lines.close();
  server.kill();
  await browser?.close();
}
