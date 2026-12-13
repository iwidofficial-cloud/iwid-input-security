import {generateDevice,generatePrivateDevice,approvePrivate,reviewPrivate,approve} from './input-security.mjs';
import {createInterface} from 'node:readline';
import assert from 'node:assert/strict';
import test from 'node:test';

if(process.argv[2]==='bridge'){
  const device=await generateDevice();
  console.log(JSON.stringify({device:device.device}));
  for await (const line of createInterface({input:process.stdin})){
    const {packet, binding, expected, trust, marker} = JSON.parse(line);
    const field=new TextEncoder().encode(marker);
    const consent = ({intent}) => Object.isFrozen(intent) && intent.account===expected.account;
    const args={device,packet,binding,expected,trust,field,confirm:consent};
    await assert.rejects(()=>approve({...args,expected:{...expected,amount:'999'}}),/mismatch/);
    await assert.rejects(()=>approve({...args,binding:{...binding,field:'other'}}),/mismatch/);
    await assert.rejects(()=>approve({...args,confirm:()=>1}),/cancelled/);
    await assert.rejects(()=>approve({...args,field:new Uint8Array(64)}),/field/);
    const delayed=new Uint8Array(field);
    let reads=0;
    const late={...args,field:undefined,readField:()=>{reads++;return delayed;}};
    await assert.rejects(()=>approve({...late,confirm:()=>false}),/cancelled/);
    await assert.rejects(()=>approve({...late,expected:{...expected,fee:'5'}}),/mismatch/);
    await assert.rejects(()=>approve({...late,field}),/field/);
    assert.equal(reads,0);
    const reply=await approve(late);
    assert.equal(reads,1);
    assert.ok(delayed.every(x=>x===0));
    const second=await approve(args);
    assert.notEqual(reply.split('.')[3],second.split('.')[3]);
    console.log(JSON.stringify({reply}));
  }
}else{
  test('the previous ES module path resolves to the same SDK',async()=>{
    const current=await import('./input-security.mjs');
    const previous=await import('./keyguard.mjs');
    assert.deepEqual(Object.keys(previous),Object.keys(current));
    for (const name of Object.keys(current)) assert.equal(previous[name],current[name]);
  });
  test('KG2 refuses extraction of both private keys and stops on older envelopes',async()=>{
    const dev=await generatePrivateDevice();
    for(const key of [dev.privateKey,dev.inbox.privateKey]){
      assert.equal(key.extractable,false);
      await assert.rejects(crypto.subtle.exportKey('jwk',key));
    }
    const opts={device:dev,packet:'KG1.A.B',trust:{service:'demo',issuer:'x',receiver:'y'},
      binding:{user:'a',session:'b',operation:'c',field:'d'},
      expected:{source:'AAA',bank:'B',account:'CCC',name:'D',amount:'1',fee:'0'}};
    let calls=0;
    await assert.rejects(approvePrivate({...opts,readField:()=>{calls++;}}));
    await assert.rejects(reviewPrivate({...opts,readField:()=>{calls++;}}));
    assert.equal(calls,0);
  });
  test('device keys stay non-extractable',async()=>{
    const a=await generateDevice(),b=await generateDevice();
    assert.notEqual(a.device,b.device);
    assert.equal(a.privateKey.extractable,false);
    await assert.rejects(crypto.subtle.exportKey('jwk',a.privateKey));
  });
  test('reject malformed and oversized packets before consent',async()=>{
    let calls=0;
    for(const packet of [null,'KG1','KG1..','KK1.A.B','A'.repeat(3073)]){
      await assert.rejects(approve({packet,confirm:()=>{calls++;return true;}}));
    }
    assert.equal(calls,0);
  });
}
