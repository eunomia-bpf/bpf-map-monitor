'use strict';

// Exercise the HTML viewer’s recording reader in Node with native and bpftool inventories.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {createHash} = require('node:crypto');
const vm = require('node:vm');

globalThis.window = globalThis;
const root = path.join(__dirname,'../..');
for (const file of ['maps-json.js','maps-files.js']) {
  vm.runInThisContext(fs.readFileSync(path.join(root,'src/records/web',file),'utf8'));
}
const old = JSON.parse(fs.readFileSync(path.join(root,'tests/fixtures/bindings/before.json'),'utf8'));
const ready = {role:'maps',stop:'end',error:null,rows:[
  {id:3,state:'read',metadata:{id:3,type:'array',type_number:2,name:'data',bytes_key:4,bytes_value:8}},
  {id:7,state:'vanished',error:{message:'Object disappeared.',errno:2}}]};
const programs = {role:'programs',stop:'end',error:null,rows:[
  {id:5,state:'read',metadata:{id:5,type:'tracepoint',type_number:5,map_ids:[3]}}]};
function observation(maps, progs=programs) {
  const b=structuredClone(old.observation);
  b.schema='bpf-map-monitor/map-observation/v4';
  b.pin_path=null;
  b.sources=Object.fromEntries([['maps',maps],['programs',progs]].map(([role,scan]) => [role,{
    ...b.sources[role], argv:['/usr/bin/python3','-I','-m','bpf_map_monitor.native_inventory',role],
    stdout_b64:Buffer.from(typeof scan === 'string' ? scan : JSON.stringify(scan)).toString('base64')}]));
  return envelope(b);
}
function envelope(b) {
  return {id:createHash('sha256').update(MapJSON.canonical(b)).digest('hex'),observation:b};
}
async function open(record) {
  const data=Buffer.from(JSON.stringify(record));
  const file={name:'saved.json',size:data.length,arrayBuffer:async()=>data};
  return (await MapFiles.add([file],{observations:[],selection:{}})).model.observations[0].view;
}
async function check() {
  assert.ok((await open(old)).maps.length);
  const baseline=await open(observation(ready));
  assert.equal(baseline.sources.maps.status,'partial');
  assert.equal(baseline.sources.maps.enumerated,2);
  assert.deepEqual(baseline.maps[1],{id:7,metadata_state:'vanished',metadata_error:'Object disappeared.'});
  assert.deepEqual(baseline.programs[0].map_ids,[3]);
  assert.equal(baseline.programs[0].map_refs_check.status,'verified');
  const rust = structuredClone(observation(ready).observation);
  rust.schema='bpf-map-monitor/map-observation/v5';
  for (const [role, record] of Object.entries(rust.sources)) {
    delete record.argv;
    record.method={reader:'libbpf',operation:'enumerate-'+role};
  }
  assert.deepEqual((await open(envelope(rust))).programs, baseline.programs);
  const directory=structuredClone(rust);
  directory.schema='bpf-map-monitor/map-observation/v6';
  const mapName='cilium_ratelimi', path='/sys/fs/bpf', alias='cilium_ratelimit_metrics';
  const maps=structuredClone(ready);
  maps.rows[0].metadata.name=mapName;
  const encode=v=>Buffer.from(JSON.stringify(v)).toString('base64');
  directory.sources.maps.stdout_b64=encode(maps);
  const scan={visited:2,unreadable:0,stop:'end',bindings:[{id:3,path:path+'/'+alias}]};
  directory.sources.pin_directory={...old.observation.sources.pin,
    method:{reader:'libbpf',operation:'scan-pin-directory',path},stdout_b64:encode(scan)};
  delete directory.sources.pin_directory.argv;
  const readPins=async(scan,body=directory)=>{
    const copy=structuredClone(body);
    copy.sources.pin_directory.stdout_b64=encode(scan);
    return open(envelope(copy));
  };
  const withPins=await readPins(scan);
  assert.equal(withPins.sources.pin_directory.status,'ok');
  assert.equal(withPins.maps[0].name,mapName);
  assert.equal(withPins.maps[0].pin_name,alias);
  assert.deepEqual(withPins.maps[0].pin_paths,[path+'/'+alias]);
  const partial=await readPins({...scan,unreadable:1});
  assert.equal(partial.sources.pin_directory.status,'partial');
  assert.equal(partial.maps[0].pin_name,alias);
  const ambiguous=await readPins({...scan,bindings:[...scan.bindings,{id:3,path:path+'/other'}]});
  assert.equal(ambiguous.maps[0].pin_name,undefined);
  assert.equal(ambiguous.maps[0].pin_paths.length,2);
  const unbound=await readPins({...scan,bindings:[{id:100,path:path+'/name'}]});
  assert.equal(unbound.maps[0].pin_paths,undefined);
  for (const [name,expected] of [['',alias],['short_name',undefined]]) {
    const copy=structuredClone(directory), updated=structuredClone(maps);
    updated.rows[0].metadata.name=name;
    copy.sources.maps.stdout_b64=encode(updated);
    assert.equal((await readPins(scan,copy)).maps[0].pin_name,expected);
  }
  const changed=structuredClone(directory);
  changed.after.mount_namespace='mnt:[99]';
  assert.equal((await readPins(scan,changed)).maps[0].pin_paths,undefined);
  const inconsistentTime=structuredClone(directory);
  inconsistentTime.sources.pin_directory.started_at=directory.started_at;
  assert.equal((await readPins(scan,inconsistentTime)).maps[0].pin_paths,undefined);
  for (const bad of [scan.bindings.concat(scan.bindings),[{id:3,path:path+'/../a'}],
    [{id:3,path:'/sys/fs/bpf-neighbour/a'}],[{id:0,path:path+'/a'}]]) {
    const result=await readPins({...scan,bindings:bad});
    assert.equal(result.sources.pin_directory.status,'invalid');
    assert.equal(result.maps[0].pin_paths,undefined);
  }
  const invalidDir=structuredClone(directory);
  invalidDir.sources.pin_directory.method.path+='//child';
  await assert.rejects(open(envelope(invalidDir)),/pin directory/);
  rust.sources.maps.method.operation='enumerate-programs';
  await assert.rejects(open(envelope(rust)), /receipt/);
  const failed={message:'Permission denied.',errno:1};
  for (const [stop,rows,status] of [['end',[],'ok'],['time_limit',[ready.rows[0]],'partial'],
    ['error',[ready.rows[0]],'partial'],['error',[],'unavailable']]) {
    const v=await open(observation({...ready,stop,rows,error:stop==='error'?failed:null}));
    assert.equal(v.sources.maps.status,status);
    assert.equal(v.maps.length,rows.length);
  }
  const broken=structuredClone(programs);
  delete broken.rows[0].metadata.map_ids;
  broken.rows[0].refs_error=failed;
  assert.deepEqual((await open(observation(ready,broken))).programs[0].map_refs_check,
    {status:'unavailable',reason:failed.message});
  const invalid=structuredClone(ready);
  invalid.rows[1].error.errno=1;
  for (const scan of [invalid,{...ready,rows:[...ready.rows].reverse()},
    {...ready,rows:[{id:3,state:'read',metadata:{id:3,type:'array',type_number:2,owner_jited:1}}]}]) {
    const v=await open(observation(scan));
    assert.equal(v.sources.maps.status,'invalid');
    assert.deepEqual(v.maps,[]);
  }
  const wide=JSON.stringify(ready).replace('"bytes_value":8','"bytes_value":8,"map_extra":18446744073709551615');
  assert.equal((await open(observation(wide))).maps[0].map_extra,'18446744073709551615');
  assert.equal((await open(observation(wide.replace('18446744073709551615','18446744073709551616')))).sources.maps.status,'invalid');
  const altered=observation(ready);
  altered.observation.sources.programs.argv[0]='/another/python';
  await assert.rejects(open(envelope(altered.observation)),/receipt/);
}
check().then(()=>console.log('Verified legacy and native inventory records.')).catch(err=>{ console.error(err); process.exitCode=1; });
