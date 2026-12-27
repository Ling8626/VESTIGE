"""Creation-time filtering is distinct from version history or retention."""
from pathlib import Path
import subprocess


def test_creation_time_utc_ranges_ties_and_invalid_values():
    subprocess.run(["node", "-e", """
const assert=require("node:assert/strict");
const {ordered, timestamp, range, upper}=require("./chronology.js");
for (const stamp of [undefined, "2025-02-29T08:00:00Z", "2026-01-01", "2026-12-01T09:00:00", 0]) {
  assert(Number.isNaN(timestamp(stamp)));
}
const values = ["2024-03-01T00:00:00Z","2024-03-01T01:00:00+01:00","2024-02-29T00:00:00Z",
                "2024-02-29T23:59:59.999Z",null,"2024-03-02T00:00:00Z"];
const source = Object.freeze(values.map((stamp,i)=>Object.freeze({id:"item"+i,created_at:stamp})));
const rows = ordered(source);
const ids = list=>list.map(item=>item.row.id);
assert.deepEqual(ids(rows), ["item2","item3","item0","item1","item5"]);
assert.equal(upper(rows,timestamp(values[0])),4);
assert.equal(upper(rows,timestamp(values[0])-1),2);
assert.deepEqual(ids(range(rows,"2024-02-29","2024-02-29")),["item2","item3"]);
assert.deepEqual(ids(range(rows,"2024-02-29","2024-03-01")),["item2","item3","item0","item1"]);
assert.deepEqual(range(rows,"2023-01-01","2023-12-31"),[]);
assert.deepEqual(range([], "2024-02-29","2024-02-29"),[]);
assert.equal(range(rows,"2024-03-02","2024-03-01"),null);
assert.equal(range(rows,"","2024-03-01"),null);
assert.equal(range(rows,"2024-02-30","2024-03-01"),null);
assert.equal(upper(rows,Infinity),5);
"""], cwd=Path(__file__).resolve().parents[2] / "web_explorer",check=True)


def test_creation_time_panel_uses_same_frustum_for_picking_and_rendering():
    subprocess.run(["node", "-e", """
const assert=require("node:assert/strict");
const {basis,project,pick}=require("./universe-space.js");
const view = {...basis({center:[0,0,0],yaw:0,pitch:0,distance:10}),shiftY:.4,lensScale:.5};
const point = {position:[0,0,0],size:1};
const center = project(point.position,view,400,800);
assert.deepEqual(center, {x:200,y:240,depth:10});
const scene={points:[point]};
assert.equal(pick(scene,view,400,800,200,240),point);
assert.equal(pick(scene,view,400,800,200,400),null);
"""], cwd=Path(__file__).resolve().parents[2] / "web_explorer",check=True)
