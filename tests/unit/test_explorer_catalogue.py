"""Isolated page streams for the signed-in Universe. Never creates a data store."""
from pathlib import Path
import subprocess


def test_catalogue_paging_visibility_and_abort():
    subprocess.run(["node", "-e", """
const assert=require("node:assert/strict");
const {pages,matches}=require("./catalogue.js");
const row=i=>({id:"test"+i, effective_status:"active", locked:false, privacy_level:"public",
  immune:false, capsule_id:"synthetic", zone:"working", content:"text"+i});
const data=(total,offset,nodes)=>({total,offset,nodes,limit:200});
async function load(replies,received=[],ctrl=new AbortController()){
  return pages(async (method,path,_,signal)=>{
    const q=new URLSearchParams(path.split("?")[1]);
    assert.equal(method,"GET");
    assert.equal(signal,ctrl.signal);
    assert.equal(q.get("limit"),"200");
    assert.equal(q.get("effective_status"),"active");
    assert.equal(q.has("include_frozen") || q.has("include_secret_stubs"),false);
    assert.equal(Number(q.get("offset")),received.length);
    const current=replies.shift();
    if(typeof current==="function")return current();
    return current;
  }, ctrl.signal, items=>received.push(...items));
}
(async()=>{
  const received=[];
  const entries=Array.from({length:403},(_,i)=>row(i));
  await load([0,200,400].map(i=>data(403,i,entries.slice(i,i+200))),received);
  assert.equal(received.length,403);
  assert.ok(matches(received[402],"text402"));
  await load([data(0,0,[])]);
  const first=data(2,0,[row(1)]);
  for(const next of [data(2,1,[row(1)]),data(3,1,[row(2)]),data(2,1,[]),data(2,0,[row(2)])]){
    const kept=[];
    await assert.rejects(load([first,next],kept));
    assert.deepEqual(kept,[row(1)]);
  }
  for(const attr of [{locked:true},{privacy_level:"vault_secret"},{capsule_status:"frozen"},
     {effective_status:"rejected"},{zone:"other"}]){
    const kept=[];
    await assert.rejects(load([data(1,0,[{...row(0),...attr}])],kept));
    assert.equal(kept.length,0);
  }
  const late=[],ctrl=new AbortController();
  await assert.rejects(load([first,()=>{ctrl.abort();return data(2,1,[row(2)])}],late,ctrl),{name:"AbortError"});
  assert.deepEqual(late,[row(1)]);
})().catch(e=>{console.error(e);process.exitCode=1});
"""], cwd=Path(__file__).resolve().parents[2]/"web_explorer", check=True)
