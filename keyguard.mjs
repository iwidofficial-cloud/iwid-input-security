/** IWID KeyGuard v1 · Browser device library. Requires a secure context. */
import {CipherSuite, DhkemX25519HkdfSha256, HkdfSha256, Aes256Gcm} from '@hpke/core';

const hpke = new CipherSuite({
  kem: new DhkemX25519HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm()
});
const order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const enc = new TextEncoder();
const ascii = s => enc.encode(s);
const ecdsa = {name:'ECDSA',namedCurve:'P-256'};
const algo = {name:'ECDSA',hash:'SHA-256'};
const now = () => Math.floor(Date.now()/1000);
const fields = ['source','bank','account','name','amount','fee'];
const refs = ['user','session','operation','field'];
function need(ok, reason='invalid') { if(!ok) throw new Error(reason); }
function join(...arrays) {
  const out = new Uint8Array(arrays.reduce((n,a)=>n+a.length,0));
  let offset=0;
  for(const a of arrays) { out.set(a,offset); offset+=a.length; }
  return out;
}
function b64(a) {return btoa(String.fromCharCode(...a)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');}
function parse(s,size) {
  need(typeof s==='string' && s.length<=3072 && /^[A-Za-z0-9_-]+$/.test(s));
  const a=Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
  need((!size||a.length===size)&&b64(a)===s);
  return a;
}
function scalar(a){return a.reduce((v,x)=>v*256n+BigInt(x),0n);}
function lowS(sig){
  need(sig.length===64);
  let s=scalar(sig.subarray(32));
  if(s>order/2n){
    s=order-s;
    for(let i=63;i>=32;i--){ sig[i]=Number(s%256n); s/=256n; }
  }
  return sig;
}
function values(o,keys){
  need(o && Object.keys(o).length===keys.length && keys.every(k=>Object.hasOwn(o,k)&&typeof o[k]==='string'));
  return keys.map(k=>o[k]);
}
function alive(p){const t=now();need(t>=Number(p[17])&&t<Number(p[18]),'expired');}

export async function generateDevice(){
  const pair=await crypto.subtle.generateKey(ecdsa,false,['sign','verify']);
  return Object.freeze({
    privateKey:pair.privateKey,
    device:b64(new Uint8Array(await crypto.subtle.exportKey('raw',pair.publicKey)))
  });
}

/** Pins and expected details must come from trusted, independent application state. */
export async function approve({packet,trust,device,binding,expected,field,readField,confirm}){
  need(typeof packet==='string' && packet.length<=3072);
  const parts=packet.split('.');
  need(parts.length===3&&parts[0]==='KG1');
  const raw=parse(parts[1]), sig=parse(parts[2],64);
  const [service,issuer,receiver]=values(trust,['service','issuer','receiver']);
  const pub=await crypto.subtle.importKey('raw',parse(issuer,65),ecdsa,false,['verify']);
  need(scalar(sig.subarray(32))<=order/2n &&
    await crypto.subtle.verify(algo,pub,sig,join(ascii('IWID/KG1/issue:'),raw)),'issuer');
  const p=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));
  need(Array.isArray(p)&&p.length===19&&p.every(x=>typeof x==='string')&&
    b64(ascii(JSON.stringify(p)))===parts[1]);
  need(device.privateKey?.extractable===false && device.privateKey.type==='private' &&
    device.privateKey.algorithm.namedCurve==='P-256' && device.device!==issuer,'device');
  const desired=['paired-1',service,'transfer','KRW',...values(binding,refs),...values(expected,fields),device.device,receiver];
  need(desired.every((v,i)=>v===p[i]),'mismatch');
  need([p[1],...p.slice(4,8)].every(x=>/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$/.test(x)));
  need([p[8],p[10]].every(x=>/^[A-Z0-9][A-Z0-9-]{2,39}$/.test(x)));
  need([p[9],p[11]].every(x=>x.length<=40&&/^[가-힣A-Za-z0-9]+(?: [가-힣A-Za-z0-9]+)*$/u.test(x)));
  need(/^[1-9][0-9]{0,11}$/.test(p[12])&&/^(0|[1-9][0-9]{0,11})$/.test(p[13]));
  parse(p[16],32);
  need(p.slice(17).every(x=>/^[1-9][0-9]{9}$/.test(x))&&p[18]-p[17]>0&&p[18]-p[17]<=120);
  alive(p);
  need(readField===undefined || (typeof readField==='function' && field===undefined),'field');
  const block=new Uint8Array(64);
  const copy=value=>{
    need(value instanceof Uint8Array && value.length>=1 && value.length<=63,'field');
    block[0]=value.length;
    block.set(value,1);
  };
  const signer=device.privateKey;
  try {
    if(!readField)copy(field);
    const ref=new Uint8Array(await crypto.subtle.digest('SHA-256',ascii(packet)));
    const recipientPublicKey=await hpke.kem.importKey('raw',parse(receiver,32).buffer,true);
    const context=await hpke.createSenderContext({recipientPublicKey,info:join(ascii('IWID/KG1/field:'),ref)});
    alive(p);
    const intent = Object.freeze(Object.fromEntries(fields.map((k,i)=>[k,p[i+8]])));
    const scope = Object.freeze(Object.fromEntries(refs.map((k,i)=>[k,p[i+4]])));
    need(await confirm(Object.freeze({service, intent, binding:scope, expires:Number(p[18])}))===true,'cancelled');
    alive(p);
    if(readField) {
      const input=await readField();
      try { copy(input); } finally { if(input instanceof Uint8Array)input.fill(0); }
      alive(p);
    }
    const box=join(new Uint8Array(context.enc),new Uint8Array(await context.seal(block)));
    need(box.length===112);
    const proof=lowS(new Uint8Array(await crypto.subtle.sign(algo,signer,join(ascii('IWID/KG1/approve:'),ref,box))));
    alive(p);
    return [packet,b64(box),b64(proof)].join('.');
  } finally { block.fill(0); }
}
