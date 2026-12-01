/* Marqit sign-in, shared by every page of the private preview.
   The data is published only as data.enc (AES-256-GCM under a random key that changes every publish). keys.json
   holds that key sealed once per user under a key derived from their password (PBKDF2-SHA256, 600,000 rounds,
   per-user salt). Everything happens in the browser; nothing is sent anywhere. "Keep me signed in" stores the
   derived key in IndexedDB as a non-extractable WebCrypto key, shared with the main page on this site.

   Marqit.unlock(onData) shows the page's #gate form if needed and calls onData(data, username) once unlocked. */
(function(){
  "use strict";
  const te=new TextEncoder(), td=new TextDecoder();
  const unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
  const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("");
  const slotId=async n=>hex(await crypto.subtle.digest("SHA-256",te.encode("gated-slot|"+n))).slice(0,24);
  const idb=()=>new Promise((res,rej)=>{const r=indexedDB.open("gated",1);r.onupgradeneeded=()=>r.result.createObjectStore("keys");r.onsuccess=()=>res(r.result);r.onerror=()=>rej(r.error)});
  async function idbDo(mode,fn){const db=await idb();return new Promise((res,rej)=>{const tx=db.transaction("keys",mode),q=fn(tx.objectStore("keys"));tx.oncomplete=()=>res(q&&q.result);tx.onerror=()=>rej(tx.error)})}
  const remembered=()=>idbDo("readonly",st=>st.get("me")).catch(()=>null);
  const remember=v=>idbDo("readwrite",st=>st.put(v,"me"));
  const forget=()=>idbDo("readwrite",st=>st.delete("me")).catch(()=>{});
  let sealedP=null;
  const sealed=()=>sealedP||(sealedP=Promise.all(["keys.json","data.enc"].map(f=>fetch(f,{cache:"no-store"}).then(r=>{if(!r.ok)throw new Error("fetch");return r.json()}))).then(([k,d])=>({k,d})));
  async function openWith(kek,slot){
    const {k,d}=await sealed(), sl=k.slots[slot];
    if(!sl||k.build!==d.build)throw new Error("nokey");
    const raw=await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(sl.iv),additionalData:te.encode("gated-key|"+k.build)},kek,unb64(sl.key));
    const dk=await crypto.subtle.importKey("raw",raw,{name:"AES-GCM"},false,["decrypt"]);
    return JSON.parse(td.decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(d.iv),additionalData:te.encode("gated-data|"+d.build)},dk,unb64(d.data))));
  }
  async function signIn(name,pw){
    const {k}=await sealed(), slot=await slotId(name), sl=k.slots[slot];
    const salt=sl?unb64(sl.salt):crypto.getRandomValues(new Uint8Array(16)), it=sl?sl.iterations:600000;
    const base=await crypto.subtle.importKey("raw",te.encode(pw),"PBKDF2",false,["deriveKey"]);
    const kek=await crypto.subtle.deriveKey({name:"PBKDF2",salt,iterations:it,hash:"SHA-256"},base,{name:"AES-GCM",length:256},false,["decrypt"]);
    if(!sl)throw new Error("nokey");               // derived anyway, so a wrong username costs the same time
    return {kek,slot,data:await openWith(kek,slot)};
  }
  async function unlock(onData){
    const html=document.documentElement, $=s=>document.querySelector(s);
    const done=(d,n)=>{html.classList.remove("locked");onData(d,n)};
    const me=await remembered();
    if(me&&me.kek){try{return done(await openWith(me.kek,me.slot),me.name)}catch(e){await forget()}}
    html.classList.add("locked");
    $("#gUser")&&$("#gUser").focus();
    $("#gateForm").addEventListener("submit",async e=>{
      e.preventDefault();
      const name=$("#gUser").value.trim().toLowerCase(), pw=$("#gPass").value.trim(), btn=$("#gGo");
      if(!name||!pw)return;
      btn.disabled=true;btn.textContent="Unlocking…";$("#gErr").textContent="";
      try{
        const r=await signIn(name,pw);
        if($("#gKeep").checked)await remember({name,slot:r.slot,kek:r.kek}).catch(()=>{});
        $("#gPass").value="";done(r.data,name);
      }catch(err){
        $("#gErr").textContent=err.message==="fetch"?"Couldn't reach the site. Check your connection and try again.":"That username and password didn't match. Check them and try again.";
        await new Promise(r=>setTimeout(r,1500));
      }finally{btn.disabled=false;btn.textContent="Sign in"}
    });
  }
  window.Marqit={unlock,signOut:async()=>{await forget();location.reload()}};
})();
