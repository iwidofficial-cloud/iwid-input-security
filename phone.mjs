import {approvePrivate,reviewPrivate,generatePrivateDevice} from './input-security.mjs';
const $=id=>document.getElementById(id);
const origin=document.documentElement.dataset.parent;
const report=state=>parent.postMessage(state,origin);
const recipient=Object.freeze({source:'DEMO-S-0071',bank:'모의은행',account:'DEMO-A-0417',name:'가람부품',fee:'0'});
const fmt=n=>Number(n).toLocaleString('ko-KR')+'원';
const messages={
  uncertain:['처리 결과 미확인','자동으로 다시 제출하지 않았습니다. 먼저 기존 요청의 승인 기록을 확인하세요.'],
  denied:['요청을 확인할 수 없습니다','PC에서 새 요청을 시작하세요.'],
  paired:['두 서명 확인','서로 다른 두 모의 기기에서 같은 계좌와 금액을 확인해 한 건을 승인했습니다.'],
  recovered:['승인 결과 복구','응답이 끊겼지만 원래 요청의 처리 결과를 조회했습니다. 서명을 다시 제출하지 않았습니다.'],
  accepted:['한 건 승인','등록 기기 서명과 암호화한 시험 표식을 검증했습니다. 실제 송금은 없습니다.'],
  matched:['입력 확인 · 한 건 승인','서버가 서명을 검증하고 시험 글자 네 개를 복호화해 대조했습니다. 실제 송금은 없습니다.'],
  incorrect:['입력이 다릅니다','입력값이 달라 이 요청은 종료했습니다. PC에서 새 요청을 시작하세요.'],
  mismatch:['서명 중단','저장한 거래처 또는 입력 금액과 다릅니다. 청구서 원본을 확인하세요.'],
  revoked:['승인 거절','서명 후 기기 등록이 해제되어 서버가 승인을 거절했습니다.'],
  once:['한 건만 승인','같은 서명을 다시 제출했지만 서버가 두 번째 처리를 거절했습니다.'],
  cancelled:['승인 취소','서명을 전송하지 않았습니다.']
};
let generation=0, current, digits='', resolveReview, deadline=0;
let entry;
let serial=Promise.resolve();
function show(name){
  for(const id of ['input','review','challenge','end'])$(id).hidden=id!==name;
}
function reset(){
  if(entry)closeEntry(false);
  if(resolveReview)resolveReview(false);
  resolveReview=undefined;current=undefined;digits='';deadline=0;
  $('clock').textContent='';$('amount').textContent='0원';$('details').replaceChildren();
}
function finish(status){
  if(!Object.hasOwn(messages,status))status='denied';
  reset();
  [$('message').textContent,$('hint').textContent]=messages[status];
  show('end');report(status);
}
async function action(body){
  const r=await fetch('/action',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify(body),credentials:'omit',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(6000)});
  if(!r.ok)throw Error('denied');
  return r.json();
}
function update(){
  $('amount').textContent=fmt(digits||0);$('check').disabled=!digits;
}
function tick(){
  if(!deadline)return;
  const seconds=Math.ceil((deadline-Date.now())/1000);
  if(seconds<=0){ generation++;finish('denied');return; }
  $('clock').textContent='남은 시간 '+seconds+'초';
}
async function start(mode,version){
  if(version!==generation)return;
  const device=await generatePrivateDevice();
  const reviewer=mode==='dual'?await generatePrivateDevice():null;
  const request=await action({device:device.device,mode,...(reviewer?{reviewer:reviewer.device}:{})});
  if(!!request.reviewPacket!==!!reviewer)throw Error('denied');
  if(version!==generation)return;
  if(mode==='keypad'&&(typeof request.sample!=='string'||!/^[A-F]{4}$/.test(request.sample)))throw Error('denied');
  $('deviceName').textContent=reviewer?'모의 기기 1 / 2':'등록 휴대폰';
  current={device,reviewer,...request};
  deadline=Date.now()+119000;tick();update();show('input');report('ready');
}
addEventListener('message',e=>{
  if(e.source!==parent||e.origin!==origin||!['normal','keypad','account','amount','revoked','repeat','recover','dual'].includes(e.data?.mode))return;
  const version=++generation;
  reset();show('end');$('message').textContent='새 요청 준비 중';$('hint').textContent='';
  serial=serial.then(()=>start(e.data.mode,version)).catch(()=>{if(version===generation)finish('denied');});
});
for(const num of ['1','2','3','4','5','6','7','8','9','000','0','⌫']){
  const btn=document.createElement('button');btn.type='button';btn.textContent=num;
  if(num==='⌫')btn.setAttribute('aria-label','한 자리 지우기');
  btn.onclick=()=>{
    if(num==='⌫')digits=digits.slice(0,-1);
    else if(digits.length+num.length<=9)digits=(digits+num).replace(/^0+/,'');
    update();
  };
  document.querySelector('.pad').append(btn);
}
function updateEntry(){
  $('mask').textContent='●'.repeat(entry.size)+'○'.repeat(4-entry.size);
  $('send').disabled=entry.size!==4;
}
function closeEntry(send){
  if(!entry||(send&&entry.size!==4))return;
  const pending=entry;entry=undefined;
  $('sample').textContent='';$('mask').textContent='';
  show('end');$('message').textContent='처리 중';$('hint').textContent='';
  if(send)pending.resolve(pending.bytes);
  else {pending.bytes.fill(0);pending.reject(Error('cancelled'));}
}
function readSample(sample,version){
  if(version!==generation)throw Error('cancelled');
  return new Promise((resolve,reject)=>{
    entry={bytes:new Uint8Array(4),size:0,resolve,reject};
    $('sample').textContent=sample;updateEntry();show('challenge');report('keypad');
    $('cancel').focus({preventScroll:true});
  });
}
for(const letter of 'ABCDEF'){
  const btn=document.createElement('button');btn.type='button';btn.textContent=letter;
  btn.onclick=()=>{
    if(!entry||entry.size===4)return;
    entry.bytes[entry.size++]=letter.charCodeAt(0);updateEntry();
  };
  document.querySelector('.letters').append(btn);
}
$('send').onclick=()=>closeEntry(true);
$('cancel').onclick=()=>closeEntry(false);
$('clear').onclick=()=>{
  if(entry){entry.bytes.fill(0);entry.size=0;updateEntry();}
};
function confirmReview({intent,role},version,sample){
  $('details').replaceChildren();
  $('reviewTitle').textContent=role==='review'?'두 번째 거래 확인':role==='primary'?'첫 번째 거래 확인':'한 건만 승인합니다';
  if(version!==generation)return false;
  const rows=[['출금',intent.source],['받는 사람',intent.name],['은행',intent.bank],
    ['계좌',intent.account],['송금액',fmt(intent.amount)],['수수료',fmt(intent.fee)],['합계',fmt(+intent.amount + +intent.fee)]];
  for(const [name,value] of rows){
    const line=document.createElement('div');line.className='line';
    const term=document.createElement('span'), val=document.createElement('b');
    term.textContent=name;val.textContent=value;line.append(term,val);$('details').append(line);
  }
  $('yes').textContent=fmt(intent.amount)+(role==='review'?' 교차 서명':sample?' 확인 후 시험 입력':' 모의 서명');
  show('review');report('confirm');$('no').focus({preventScroll:true});
  return new Promise(resolve=>{resolveReview=resolve;});
}
for(const id of ['yes','no'])$(id).onclick=()=>{
  if(!resolveReview)return;
  resolveReview(id==='yes');resolveReview=undefined;
  show('end');$('message').textContent='처리 중';$('hint').textContent='';
};
$('check').onclick=async()=>{
  if(!digits||!current)return;
  const version=generation;
  const active=current;current=undefined;
  const expected={...recipient,amount:digits};
  digits='';update();
  try{
    const {packet,trust,device,binding,sample,reviewer,reviewPacket,first}=active;
    const params={packet,trust,device,binding,expected,confirm:request=>confirmReview(request,version,sample)};
    let reply=first,review;
    if(first)review=await reviewPrivate(params);
    else reply=await approvePrivate({...params,paired:!!reviewer,
      readField:()=>sample?readSample(sample,version):new TextEncoder().encode('IWID-DEMO-FIELD')});
    if(version!==generation)return;
    if(reviewer){
      current={packet:reviewPacket,trust,device:reviewer,binding,first:reply};
      $('details').replaceChildren();$('deviceName').textContent='모의 기기 2 / 2';
      update();show('input');report('second');return;
    }
    const run=binding.operation;
    let result;
    try{
      result=await action({run,reply,...(review?{review}:{})});
    }catch{
      if(version!==generation)return;
      try {
        result=await action({run,reconcile:reply.split('.')[1]});
      }catch{
        result={state:'uncertain'};
      }
    }
    if(version===generation)finish(result.state);
  }catch(e){
    if(version===generation)finish(['cancelled','mismatch'].includes(e.message)?e.message:'denied');
  }
};
setInterval(tick,500);
report('loaded');
