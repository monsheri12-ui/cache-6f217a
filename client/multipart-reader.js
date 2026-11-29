/* Static saved-version adapter. Ciphertext only; no credential or crypto override. */
(function(root){
  'use strict';
  const MAX_CHUNK_BYTES=20*1024*1024,MAX_TOTAL_BYTES=64*1024*1024,MAX_CHUNKS=8;
  const fail=code=>{throw new Error('multipart-'+code);};
  const exact=(value,keys)=>value!==null&&typeof value==='object'&&!Array.isArray(value)&&
    Object.keys(value).length===keys.length&&keys.every(key=>Object.prototype.hasOwnProperty.call(value,key));
  const uint=(value,min,max)=>Number.isSafeInteger(value)&&value>=min&&value<=max;
  const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
  function validatePayload(payload,base){
    if(!exact(payload,['format','aad','encoding','bytes','ciphertextSHA256','chunks'])||
       payload.format!=='personal-vault-multipart-cipher-v1'||payload.aad!=='application'||payload.encoding!=='gzip'||
       !uint(payload.bytes,32,MAX_TOTAL_BYTES)||!digest(payload.ciphertextSHA256)||
       !Array.isArray(payload.chunks)||!uint(payload.chunks.length,2,MAX_CHUNKS))fail('metadata');
    let baseURL;
    try{baseURL=new URL(base);}catch{fail('base');}
    if(!/^https?:$/.test(baseURL.protocol)||baseURL.username||baseURL.password||baseURL.search||baseURL.hash||
       (root.location&&baseURL.origin!==root.location.origin))fail('base');
    const chunks=[],seen=new Set();let offset=0;
    for(let index=0;index<payload.chunks.length;index++){
      const part=payload.chunks[index];
      if(!exact(part,['index','offset','url','bytes','sha256'])||part.index!==index||part.offset!==offset||
         !uint(part.bytes,1,MAX_CHUNK_BYTES)||!digest(part.sha256)||
         part.url!=='assets/'+part.sha256+'.bin'||seen.has(part.url))fail('chunk-metadata');
      const url=new URL(part.url,baseURL);
      if(url.origin!==baseURL.origin||url.username||url.password||url.search||url.hash)fail('path');
      offset+=part.bytes;if(offset>payload.bytes)fail('total');
      seen.add(part.url);chunks.push(Object.freeze({index,offset:part.offset,url:url.href,bytes:part.bytes,sha256:part.sha256}));
    }
    if(offset!==payload.bytes)fail('total');
    return Object.freeze({bytes:payload.bytes,ciphertextSHA256:payload.ciphertextSHA256,chunks:Object.freeze(chunks)});
  }
  async function sha256(bytes){
    const hashed=new Uint8Array(await root.crypto.subtle.digest('SHA-256',bytes));
    return Array.from(hashed,value=>value.toString(16).padStart(2,'0')).join('');
  }
  async function boundedBody(response,expected){
    if(!response.ok||response.status!==200)fail('network');
    const length=response.headers.get('content-length');
    // Fetch exposes decoded bytes; Content-Length describes the encoded HTTP body.
    const encoded=(response.headers.get('content-encoding')||'identity').trim().toLowerCase()!=='identity';
    if(length!==null&&(!/^(0|[1-9][0-9]*)$/.test(length)||(!encoded&&Number(length)!==expected)))fail('length');
    if(!response.body||typeof response.body.getReader!=='function')fail('stream');
    const reader=response.body.getReader(),result=new Uint8Array(expected);let received=0;
    try{
      while(true){
        const next=await reader.read();if(next.done)break;
        if(!(next.value instanceof Uint8Array)||received+next.value.length>expected)fail('length');
        result.set(next.value,received);received+=next.value.length;
      }
      if(received!==expected)fail('length');
      return result;
    }catch(error){try{await reader.cancel();}catch{}throw error;}
    finally{reader.releaseLock();}
  }
  async function readApplication(payload,base){
    // Validate/copy all untrusted metadata before the first network request or allocation.
    const checked=validatePayload(payload,base),application=new Uint8Array(checked.bytes);
    for(const part of checked.chunks){
      const response=await root.fetch(part.url,{credentials:'same-origin',cache:'no-store',redirect:'error'});
      const cipher=await boundedBody(response,part.bytes);
      if(await sha256(cipher)!==part.sha256)fail('chunk-hash');
      application.set(cipher,part.offset);
    }
    if(await sha256(application)!==checked.ciphertextSHA256)fail('ciphertext-hash');
    if(application[0]!==80||application[1]!==86||application[2]!==49||application[3]!==0)fail('envelope');
    return application;
  }
  if(Object.prototype.hasOwnProperty.call(root,'PERSONAL_VAULT_MULTIPART'))fail('namespace');
  Object.defineProperty(root,'PERSONAL_VAULT_MULTIPART',{value:Object.freeze({validatePayload,readApplication}),writable:false,configurable:false});
})(globalThis);
