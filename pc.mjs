const child=document.querySelector('iframe');
const origin=new URL(child.src).origin;
const scenario=document.querySelector('#scenario');
const result=document.querySelector('#result');
const messages={ready:'휴대폰 입력 대기',confirm:'휴대폰에서 세부 내용 확인',accepted:'승인 완료 · 모의 기록 1건',
  uncertain:'결과 미확인 · 재제출 중단',second:'두 번째 기기 · 금액 재입력',paired:'두 기기 확인 · 한 건 승인',recovered:'재제출 없이 승인 확인',
  once:'첫 제출만 승인 · 중복 거절',revoked:'기기 등록 해제 · 거절',mismatch:'거래 불일치 · 서명 중단',
  keypad:'모의 키패드 입력 대기',matched:'암호화 입력 확인 · 승인 완료',
  incorrect:'시험 문구 불일치 · 거절',cancelled:'사용자 취소',denied:'확인 불가 · 새 요청 필요'};
const begin=()=>{
  result.textContent='요청 준비 중';
  child.contentWindow.postMessage({mode:scenario.value},origin);
};
addEventListener('message',e=>{
  if(e.source!==child.contentWindow||e.origin!==origin||typeof e.data!=='string')return;
  if(e.data==='loaded')begin();
  if(Object.hasOwn(messages,e.data))result.textContent=messages[e.data];
});
scenario.onchange=begin;
document.querySelector('#restart').onclick=begin;
begin();
