"""Deterministic geometry and camera behaviour on ephemeral in-memory catalogues."""
import subprocess
from pathlib import Path


def _node(source):
    subprocess.run(["node", "-e", """
const assert = require("node:assert/strict");
const {layout, Camera, basis, project, pick} = require("./universe-space.js");
const zones = ["working","episodic","factual","preference","summary","procedural"];
const records = Array.from({length:10000}, (_,i)=>({
  id:"item"+i, zone:zones[i%6], capsule_id:"capsule"+(i%17), immune:i%10===0
}));
const approx=(x,y)=>assert.ok(Math.abs(x-y)<1e-7);
""" + source], cwd=Path(__file__).resolve().parents[2] / "web_explorer", check=True)


def test_quality_budget_hysteresis_and_idle_frames():
    _node("""
const {Quality}=require("./universe-space.js");
const quality=new Quality();
assert.deepEqual(quality.budget(1000000,3),{ratio:2,dust:1});
for(let i=0;i<100;i++) { quality.sample(180); quality.sample(0); }
assert.equal(quality.level,0);
for(let i=0;i<46;i++) quality.sample(50);
assert.equal(quality.level,2);
assert.equal(quality.budget(1000000,1).ratio,.8);
for(let i=0;i<200;i++) quality.sample(16);
assert.equal(quality.level,2);
for(let i=0;i<220;i++) quality.sample(16);
assert.equal(quality.level,0);
for(const [name,cap] of [["high",5800000],["balanced",3000000],["saver",1400000]]) {
  quality.reset(name);
  const budget=quality.budget(12000000,2);
  approx(budget.ratio**2*12000000,cap);
  for(let i=0;i<200;i++) assert.equal(quality.sample(60),false);
  assert.deepEqual(quality.budget(12000000,2),budget);
}
""")


def test_space_is_stable_across_paging_and_additions():
    _node("""
const before=layout(records.slice(0,1000)), after=layout(records.slice().reverse());
assert.equal(after.points.length,10000);
assert.equal(after.clusters.size,102);
assert.equal(after.zones.size,6);
for(const p of before.points) {
  assert.deepEqual(p.position,after.byId.get(p.id).position);
  assert.ok(p.position.every(Number.isFinite));
}
const opaque=records.slice(0,4).map((r,i)=>({...r,...[{locked:true},{privacy_level:"vault_secret"},
  {effective_status:"locked_opaque"},{zone:"absent"}][i]}));
assert.equal(layout(opaque).points.length,0);
assert.equal(layout([records[0],records[0]]).points.length,1);
const set=after.clusters.values().next().value.members;
const xyz=i=>set.map(p=>p.position[i]);
for (let i=0;i<3;i++) assert.ok(Math.max(...xyz(i))-Math.min(...xyz(i))>2);
const pts=set.slice(0,4).map(x=>x.position);
const [u,v,w]=pts.slice(1).map(p=>p.map((x,i)=>x-pts[0][i]));
const vol=u[0]*(v[1]*w[2]-v[2]*w[1])+u[1]*(v[2]*w[0]-v[0]*w[2])+u[2]*(v[0]*w[1]-v[1]*w[0]);
assert.ok(Math.abs(vol)>.00001);
""")


def test_global_frame_fit_and_foreground_picking():
    _node("""
const cam = new Camera();
for(const count of [0,3,100,1000,10000]){
  const scene=layout(records.slice(0,count));
  for(const [w,h] of [[390,844],[1280,800],[1512,982],[1920,1080]]){
    cam.home(scene,w/h,true);
    const view=basis(cam.pose);
    for(const p of scene.points) {
      const s=project(p.position,view,w,h);
      assert.ok(s && s.x>0 && s.y>0 && s.x<w && s.y<h);
    }
    if(!count) assert.equal(pick(scene,view,w,h,w/2,h/2),null);
    else {
      const s=project(scene.points[0].position,view,w,h);
      assert.equal(pick(scene,view,w,h,s.x,s.y).id,"item0");
    }
  }
}
const view=basis({center:[0,0,0],yaw:0,pitch:0,distance:10});
assert.equal(project([0,0,20],view,1280,800), null);
const points=[{position:[0,0,1],size:1},{position:[0,0,9],size:1}];
assert.equal(pick({points},view,1280,800,640,400),points[1]);
""")


def test_orbit_flight_focus_interruption_and_history():
    _node("""
const cam=new Camera(), points=layout(records.slice(0,100));
cam.home(points,1.6,true);
const start=cam.pose;
cam.turn(.6,.4);
cam.step(.016,true);
assert.equal(cam.pose.distance,start.distance);
assert.notDeepEqual(basis(cam.pose).eye,basis(start).eye);
cam.mode="fly";
const eye=basis(cam.pose).eye;
cam.turn(.9,-.6);
for(let i=0;i<40;i++){
  cam.step(.016,false);
  basis(cam.pose).eye.forEach((x,j)=>approx(x,eye[j]));
}
cam.focus(points.points[3],1.6);
cam.step(.016,false);
assert.ok(cam.flying);
cam.move(1,2,3);
assert.ok(!cam.flying);
cam.step(.016,true);
const old=cam.pose;
cam.focus(points.points[12],1.6,true);
const p=project(points.points[12].position,basis(cam.pose),1280,800);
approx(p.x,640); approx(p.y,400);
assert.ok(cam.back(true));
assert.deepEqual(cam.pose,old);
cam.mode="orbit";
for(let i=0;i<250;i++) cam.zoom(-10);
cam.step(.016,true);
assert.ok(cam.pose.distance>=.34);
for(let i=0;i<250;i++) cam.zoom(10);
cam.step(.016,true);
assert.ok(cam.pose.distance<=740);
cam.home(points,1.6,true);
assert.ok(!cam.back());
""")
