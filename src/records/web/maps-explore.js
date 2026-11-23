'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const pageSize = 30;
  let model;
  let sel;
  let limit = pageSize;
  let liveUrls = [];
  let shownSources = null;
  let loading=false;

  function node(tag, text, cls) {
    const n = document.createElement(tag);
    if (text !== undefined) n.textContent = text;
    if (cls) n.className = cls;
    return n;
  }
  function option(value, text) {
    const n = node('option', text);
    n.value = String(value);
    return n;
  }
  // Keep native identifiers and command output inert, including bidi and terminal controls.
  function visible(s) {
    return String(s ?? '').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/gu,
      c => '\\u' + c.charCodeAt(0).toString(16).padStart(4,'0'));
  }
  function entry(side) { return model.observations.find(item => item.view.id === sel[side]); }
  function slot(side) { return side === 'before' ? 'beforeProgram' : 'afterProgram'; }
  function sideName(side) { return side === 'before' ? 'First' : 'Second'; }
  function label(item) { return visible(item.label || item.view.node || item.view.id); }
  function stamp(s) { return s ? s.replace('T',' ').replace(/\.\d+Z$/,' UTC') : 'Unknown'; }
  function stampFull(s) { return s ? s.replace('T',' ').replace(/Z$/,' UTC') : 'Unknown'; }
  function message(text,error=false) {
    $('message').textContent = text; $('message').hidden = !text; $('message').classList.toggle('is-error',error);
  }
  function programEvidence(item) {
    const records = new Map();
    const priority = {'Cgroup attachment':0,'XDP loader chain':0,'XDP interface attachment':1,'Program pin':2};
    const sources = (item.contexts || []).filter(c=>c.status==='ok' && c.programs?.length)
      .sort((a,b)=>(priority[a.role] ?? 3) - (priority[b.role] ?? 3));
    for (const source of sources) {
      for (const candidate of source.programs) {
        if (!records.has(candidate.id)) records.set(candidate.id,[]);
        records.get(candidate.id).push({source,candidate});
      }
    }
    return records;
  }
  function allChoices(item) {
    const choices = new Set(item.view.programs.map(p => p.id));
    for (const ctx of item.contexts || []) {
      if (ctx.status === 'ok') for (const p of ctx.programs || []) choices.add(p.id);
    }
    return choices;
  }
  function restore(selection = {}) {
    const ids = model.observations.map(item => item.view.id);
    const before = ids.includes(selection.before) ? selection.before : ids[0] || null;
    const after = ids.includes(selection.after) && selection.after !== before ? selection.after : null;
    sel = {before, after, beforeProgram:null, afterProgram:null, pin:false, mapId:null,
      listSide:after && selection.listSide === 'after' ? 'after':'before',
      listKind:selection.listKind === 'programs' ? 'programs':'maps',
      query:typeof selection.query === 'string' ? selection.query.slice(0,512):''};
    if (Number.isInteger(selection.mapId) && selection.mapId > 0) sel.mapId = selection.mapId;
    else if (typeof selection.pin === 'boolean') sel.pin = selection.pin;
    else sel.pin = Boolean(entry('before')?.view.pin_path);
    for (const side of ['before','after']) {
      const key = slot(side), item = entry(side);
      if (item && item.view.id === selection[side] && allChoices(item).has(selection[key])) sel[key] = selection[key];
    }
  }
  function target(o) {
    if (sel.pin) return o.pinned_map;
    return o.maps.find(m => m.id === sel.mapId) || (o.pinned_map?.id === sel.mapId ? o.pinned_map : null);
  }
  function relation(o, pid) {
    const m = target(o), p = o.programs.find(x => x.id === pid);
    if (!o.scope_verified || !m) return 'unknown';
    if (pid === null) return 'unselected';
    if (!Array.isArray(p?.map_ids)) return 'unknown';
    return p.map_ids.includes(m.id) ? 'listed':'not-listed';
  }
  function compareScope(a,b) {
    if (!a.scope_verified || !b.scope_verified || !a.machine_id || a.machine_id !== b.machine_id ||
        !a.boot_id || a.boot_id !== b.boot_id) return 'Machine or boot identity differs or is unverified.';
    if (sel.pin && (!a.pin_path || a.pin_path !== b.pin_path || !a.mount_namespace ||
        a.mount_namespace !== b.mount_namespace)) return 'The captured pin path or its mount namespace differs or is unknown.';
    if (!a.time_verified || !b.time_verified || !window.MapFiles.utcKey(a.finished_at) || !window.MapFiles.utcKey(b.started_at) ||
        window.MapFiles.utcKey(a.finished_at) >= window.MapFiles.utcKey(b.started_at)) return 'The observation windows overlap, are reversed or have inconsistent times.';
    return '';
  }
  function result() {
    const a = entry('before').view;
    const b = entry('after')?.view;
    const current = b || a;
    const pid = b ? sel.afterProgram : sel.beforeProgram;
    const m = target(current), first = target(a);
    const rel = relation(current,pid);
    if (!sel.pin && sel.mapId === null) return ['Select a target','Choose a map to investigate.',
      'Search the inventory by map name, or choose a program to see its reported map IDs.','Choose an object from the inventory.','neutral'];
    if (b) {
      const why = compareScope(a,b);
      if (why) return ['Comparison unknown','The observations cannot be aligned.',why,
        'Check the selected windows and their machine, boot and mount identity.','unknown'];
    }
    if (!current.scope_verified) return ['Scope unknown','The observation scope is unverified.',
      'Machine, boot or mount identity could not be established.','Inspect the source gaps and capture again in the intended context.','unknown'];
    const tname = sel.pin ? 'pin' : 'map';
    if (!m || (b && !first)) {
      const explain = b ? [first ? 'The first read reported map '+first.id+'.':'The first target is unknown.',
        m ? 'The second read reported map '+m.id+'.':'The second target is unknown.'].join(' ') : 'The requested target could not be read.';
      return ['Target unknown','The '+tname+' lookup is incomplete.',explain,
        'Inspect the original lookup and permissions. A missing read cannot establish removal.','unknown'];
    }
    const unread = m.metadata_state ? m : first?.metadata_state ? first : null;
    if (unread) return ['Metadata unavailable','Map ID '+unread.id+' was enumerated.',
      visible(unread.metadata_error),'Check the recorded source window before inspecting this object.','unknown'];
    const changed = b && first.id !== m.id;
    const compared = b ? (changed ? 'The pin reported map '+first.id+' first and map '+m.id+' second.' :
      'Both windows reported map '+m.id+'. Its lifetime and contents between reads are unknown.') :
      (sel.pin ? 'The captured pin reported map '+m.id+'.':'The inventory reported map '+m.id+'.');
    if (rel === 'not-listed') return ['Reference differs','Program '+pid+' does not list map '+m.id+'.',compared,
      'Check the active program, the path the reader opens and any map file descriptor it already holds.','attention'];
    if (pid !== null && rel === 'unknown') return ['Reference unknown','Map references for program '+pid+' are unknown.',compared,
      'Check the program source status and obtain an explicit map ID list for the intended program.','unknown'];
    if (changed) return ['Pin target changed','The pin moved from map '+first.id+' to map '+m.id+'.',
      pid === null ? 'No second program has been selected.' : 'Program '+pid+' lists the new map.',
      'If the application reloaded, check which entries should survive and whether its rules or counters were restored.','neutral'];
    if (rel === 'listed') return ['Reference reported','Program '+pid+' lists map '+m.id+'.',compared,
      'Check application counters, rules or workload results to establish what the program actually did.','neutral'];
    return ['Map observed',b ? 'Both windows reported map '+m.id+'.' : 'Map '+m.id+' was observed.',
      b ? 'Two readings of one number do not establish uninterrupted lifetime or contents.' : visible(current.pin_path && sel.pin ? current.pin_path : m.name || m.type),
      'Choose the intended program from its attachment or loader evidence to check its binding.','neutral'];
  }
  function renderFinding() {
    const [tag,title,explanation,next,tone] = result();
    $('finding-panel').dataset.tone = tone;
    $('investigation-grid').classList.toggle('has-target',sel.pin || sel.mapId!==null);
    $('state-tag').textContent = tag;
    $('finding').textContent = title;
    $('relation-detail').textContent = explanation;
    $('next-action').replaceChildren(node('strong','Next check. '), document.createTextNode(next));
  }
  function windowLabel(item, i) {
    return label(item) + ' · ' + stamp(item.view.started_at) + ' · ' + item.view.id.slice(0,8);
  }
  function renderWindows() {
    for (const side of ['before','after']) {
      const control = $('window-'+side);
      const opts = side === 'after' ? [option('','Single observation')] : [];
      model.observations.forEach((item,i) => {
        if (side === 'after' && item.view.id === sel.before) return;
        opts.push(option(item.view.id,windowLabel(item,i)));
      });
      control.replaceChildren(...opts);
      control.value = sel[side] || '';
    }
    $('inventory-scope').hidden = !sel.after;
    $('list-window').value = sel.listSide;
  }
  function chooseMap(id, pin) {
    message('');sel.mapId = pin ? null : id; sel.pin = pin;
    updateInvestigation(); renderInventory();
  }
  function chooseProgram(side,id) {
    message('');sel[slot(side)] = id;
    updateInvestigation(); renderInventory();
  }
  function objectButton(name,id,description,active,fn) {
    const button = node('button',undefined,'object');
    button.type='button'; button.setAttribute('aria-pressed', String(active));
    button.append(node('span',visible(name),'object-name'));
    button.append(node('span',id === null ? 'Unknown' : '#'+id,'object-id'));
    button.append(node('small',visible(description)));
    button.addEventListener('click',() => {
      fn();
      // Updating a list may recreate rows; leave keyboard focus on the selected object.
      const selected = $('object-list').querySelector('[aria-pressed="true"]');
      if (selected) selected.focus({preventScroll:true});
    });
    return button;
  }
  function rowName(row) {
    if (!row.metadata_state) return row.pin_name || row.name || '(unnamed)';
    return row.metadata_state === 'vanished' ? 'Object vanished' : 'Metadata unavailable';
  }
  function renderInventory() {
    const side = sel.listSide, item = entry(side);
    const o = item.view, prog = sel.listKind === 'programs', src = prog ? 'programs':'maps';
    $('list-maps').setAttribute('aria-pressed',String(!prog));
    $('list-programs').setAttribute('aria-pressed',String(prog));
    $('inventory-title').textContent = prog ? 'Program inventory':'Map inventory';
    $('map-search').value = sel.query;
    const query = sel.query.toLocaleLowerCase().trim();
    const matches = s => !query || s.toLocaleLowerCase().includes(query);
    const evidence = prog ? programEvidence(item) : new Map();
    $('map-search').placeholder=prog?'Name, ID, attachment or role':'Search by name or ID';
    const rows = o[src].filter(obj => {
      const names=(evidence.get(obj.id) || []).flatMap(({source,candidate})=>[source.label,candidate.role,candidate.name]);
      return matches([obj.id,obj.type,rowName(obj),obj.name,...(obj.pin_paths || []),...names].join(' '));
    }).sort((a,b)=>a.id-b.id);
    const elements = [];
    if (!prog && o.pin_path && matches('captured pin '+o.pin_path+' '+(o.pinned_map?.name || '')+' '+(o.pinned_map?.id ?? ''))) {
      elements.push(objectButton('Captured pin',o.pinned_map?.id ?? null,o.pin_path,sel.pin,()=>chooseMap(null,true)));
    }
    for (const row of rows.slice(0,limit)) {
      const hit=evidence.get(row.id)?.[0];
      const detail=row.metadata_state ? row.metadata_error :
        [row.type,hit?.candidate.role,hit?.source.label].filter(value => value != null).join(' · ');
      elements.push(objectButton(rowName(row),row.id,detail,
        prog ? row.id===sel[slot(side)] : !sel.pin && row.id===sel.mapId,
        () => prog ? chooseProgram(side,row.id):chooseMap(row.id,false)));
    }
    const suffix=(prog?'program':'map')+(rows.length===1?'':'s');
    const source=o.sources[src];
    const count=rows.length + ' ' + suffix + (query ? (rows.length===1?' matches':' match') : ' in this window');
    if (source?.status === 'partial') {
      const boundary = source.stop === 'end' ? 'metadata incomplete' : 'total unknown';
      const unit = query ? 'matching ID' : (prog ? 'program ID' : 'map ID');
      const seen = rows.length + ' ' + unit + (rows.length === 1 ? '' : 's');
      $('list-status').textContent = seen + (query ? ' in captured rows' : ' enumerated') + ' · ' + boundary;
    } else {
      $('list-status').textContent = source?.status === 'ok' ? count :
        'Unknown inventory · ' + (source?.reason || 'source unavailable');
    }
    if (!elements.length) elements.push(node('p',query ? 'No visible objects match your search.' : 'No object rows to display.','muted'));
    $('object-list').replaceChildren(...elements);
    $('more-objects').hidden = rows.length <= limit;
    $('more-objects').textContent = 'Show more ('+Math.max(0,rows.length-limit)+' remaining)';
  }
  function pair(dl,key,val) { dl.append(node('dt',key),node('dd',val)); }
  function chooser(item,side,evidence) {
    const o = item.view, m = target(o);
    const control = node('select',undefined,'program-select'); control.id='program-'+side;
    control.append(option('','Choose a program…'));
    const groups = new Map();
    for (const [id,records] of evidence) {
      const {candidate,source}=records[0];
      const location=visible(source.role+' · '+source.label);
      if (!groups.has(location)) {
        const group=node('optgroup');
        group.label=location;
        groups.set(location,group);
        control.append(group);
      }
      const name=candidate.name || o.programs.find(p=>p.id===id)?.name || '(unnamed)';
      groups.get(location).append(option(id,visible(candidate.role+' · '+name+' #'+id+' · '+source.label)));
    }
    const ref = node('optgroup'); ref.label='Programs listing the selected map';
    const other = node('optgroup'); other.label='Other visible programs';
    for (const p of [...o.programs].sort((a,b)=>a.id-b.id)) {
      if (evidence.has(p.id)) continue;
      const group = m && p.map_ids?.includes(m.id) ? ref : other;
      group.append(option(p.id,visible(rowName(p)+(p.type == null ? '' : ' · '+p.type)+' #'+p.id)));
    }
    if (ref.children.length) control.append(ref);
    if (other.children.length) control.append(other);
    control.value=sel[slot(side)] === null ? '' : String(sel[slot(side)]);
    control.addEventListener('change',() => {
      chooseProgram(side,control.value ? Number(control.value):null);
      $('program-'+side)?.focus({preventScroll:true});
    });
    return control;
  }
  function card(item,side) {
    const o=item.view, id=sel[slot(side)], m=target(o);
    const p=o.programs.find(obj=>obj.id===id), role=relation(o,id);
    const ar=node('article',undefined,'binding');
    const presence=node('h3');
    presence.append(node('span',undefined,'window-dot'+(side==='after'?' second':'')),node('span',sideName(side)+' observation')); ar.append(presence);
    ar.append(node('p',visible(o.node)+' · '+stamp(o.started_at),'window-meta'));
    if (sel.pin) ar.append(node('p',visible(o.pin_path || 'Pin path unknown'),'pin-path mono'));
    const data=node('dl',undefined,'pairs');
    pair(data,'Map',m ? '#'+m.id+' · '+visible(rowName(m)) : 'Unknown');
    if (m?.metadata_state) pair(data,'Metadata',visible(m.metadata_error));
    else if (m) {
      pair(data,'Map type',visible(m.type));
      if (m.pin_name && m.name !== m.pin_name) pair(data,'Kernel name',visible(m.name || '(unnamed)'));
      for (const path of m.pin_paths || []) pair(data,'Pin path',visible(path));
    }
    if (id !== null) pair(data,'Reference',role==='listed'?'Listed by program #'+id:role==='not-listed'?'Absent from program #'+id+' list':'Unknown');
    ar.append(data);
    const evidence=programEvidence(item);
    const lab=node('label',sideName(side)+' program','program-label'); lab.htmlFor='program-'+side; ar.append(lab,chooser(item,side,evidence));
    const records=evidence.get(id) || [];
    if (records.length) {
      const labels=records.map(({source,candidate})=>visible(candidate.role+' · '+(candidate.name || p?.name || '(unnamed)')+' #'+id+' · '+source.label));
      for (const text of new Set(labels)) ar.append(node('p',text,'program-note'));
      if (!p) ar.append(node('p','The source reports this ID, but no corresponding program record is available in the inventory.','gap'));
      else if (p.name && records.some(({candidate})=>candidate.name && candidate.name!==p.name)) {
        ar.append(node('p','The program name differs between the attached source and the inventory. Verify the target and the read times.','gap'));
      }
    }
    else if (id===null) {
      const named=(item.contexts || []).filter(c=>c.status==='ok' && c.programs?.length);
      const hints=[...new Set(named.flatMap(c=>c.programs.map(v=>v.role)))];
      ar.append(node('p',named.length
        ? 'Available from native sources: '+visible(hints.slice(0,4).join(', '))+'.'
        : 'No attachment or loader evidence supplied. An inventory name alone cannot establish the active program.','program-note'));
    }
    else ar.append(node('p','Inventory selection. This observation alone cannot identify the active attachment.','program-note'));
    if (p && Array.isArray(p.map_ids)) {
      const links=node('div',undefined,'map-links'); links.append(node('small','Reported map IDs'));
      for (const ref of p.map_ids) {
        const bt=node('button','#'+ref); bt.type='button'; bt.title='Inspect map '+ref+' by numeric ID';
        bt.addEventListener('click',()=>{chooseMap(ref,false);$('finding').focus({preventScroll:true});$('finding').scrollIntoView({block:'nearest'});});
        links.append(bt);
      }
      if (!p.map_ids.length) links.append(node('small','Empty list'));
      ar.append(links);
    }
    if (p?.map_refs_check?.status === 'unavailable')
      ar.append(node('p', 'Direct reference query · ' + visible(p.map_refs_check.reason), 'gap'));
    if (p?.map_refs_check?.status === 'verified')
      ar.append(node('p', 'Direct references checked against the kernel.', 'program-note'));
    for (const issue of o.issues || []) ar.append(node('p','Gap · '+visible(issue),'gap'));
    return ar;
  }
  function revokeUrls() { for (const url of liveUrls) URL.revokeObjectURL(url); liveUrls = []; }
  function byteArray(b64) { return Uint8Array.from(atob(b64),c=>c.charCodeAt(0)); }
  function raw(body,name,bytes) {
    if (!bytes.length) { body.append(node('p',name+' · empty'));return; }
    const text = new TextDecoder().decode(bytes);
    const header = node('div',undefined,'source-actions');
    header.append(node('strong',name+' · '+bytes.length+' bytes'));
    const url=URL.createObjectURL(new Blob([bytes],{type:'application/octet-stream'}));
    liveUrls.push(url);
    const download=node('a','Download '+name);download.href=url;download.download=name+'.bin'; header.append(download);
    const pre=node('pre',visible(text.slice(0,8192)));
    if (text.length>8192) {
      const b=node('button','Show full text');b.type='button';
      b.addEventListener('click',()=>{pre.textContent=visible(text);b.remove();});header.append(b);
    }
    body.append(header,pre);
  }
  function disclosure(label,make) {
    const details=node('details');details.append(node('summary',label));
    let ready=false;
    details.addEventListener('toggle',()=>{
      if (details.open && !ready) { details.append(make()); ready=true; }
    });
    return details;
  }
  function workloadFields(text) {
    if (text.length>65536) return null;
    let value;
    try { value=JSON.parse(text); } catch { return null; }
    if (!value || typeof value!=='object') return null;
    const fields=[];
    let truncated=false;
    function visit(obj,path) {
      if (fields.length>=256 || path.length>8) {truncated=true;return;}
      if (Array.isArray(obj)) {
        fields.push([path.join(' › ') || '(root)',obj.length+' item'+(obj.length===1?'':'s')]);
      } else if (obj && typeof obj==='object') {
        const entries=Object.entries(obj);
        if (!entries.length) fields.push([path.join(' › ') || '(root)','Empty object']);
        for (const [k,v] of entries) {
          if (fields.length>=256) { truncated=true;break; }
          visit(v,[...path,k]);
        }
      } else {
        const label=typeof obj==='number' && Number.isInteger(obj) && !Number.isSafeInteger(obj)
          ? 'See original value' : JSON.stringify(obj);
        fields.push([path.join(' › '),label]);
      }
    }
    visit(value,[]);
    if (!fields.length) return null;
    const panel=node('div',undefined,'workload-fields'), label=node('label','Find a JSON field');
    const input=node('input');input.type='search';input.placeholder='Filter by field name';label.append(input);
    const status=node('small'), list=node('dl',undefined,'pairs');
    function show() {
      const q=input.value.toLocaleLowerCase().trim();
      const rows=fields.filter(([key])=>key.toLocaleLowerCase().includes(q));
      list.replaceChildren();
      const preview=s=>visible(s.length>160 ? s.slice(0,160)+'…' : s);
      for (const [k,v] of rows.slice(0,8)) pair(list,preview(k),preview(v));
      status.textContent=(rows.length ? 'Showing '+Math.min(8,rows.length)+' of '+rows.length+' fields' : 'No matching fields')
        +(truncated?' in the indexed portion.':'.');
    }
    input.addEventListener('input',show);
    show();
    panel.append(label,status,list);
    return panel;
  }
  function sourcePane(item,side) {
    const o=item.view;
    const container=node('div',undefined,'source-window');
    container.append(node('h3',sideName(side)+' · '+label(item)));
    const groups=item.contexts || [];
    for (const ctx of groups) {
      const status=ctx.role==='Workload evidence' && ctx.status==='ok' ? 'saved text' : ctx.status;
      const name=(ctx.role || 'Context')+' · '+ctx.label+' · '+status;
      container.append(disclosure(visible(name),()=>{
        const body=node('div',undefined,'source-body');
        if (ctx.source) body.append(node('p',visible(ctx.source)));
        if (ctx.clock) body.append(node('p',visible(ctx.clock)));
        if (ctx.command?.length) body.append(node('p',visible(ctx.command.join(' ')),'command'));
        if (ctx.exit_code!=null) body.append(node('p','Exit status '+ctx.exit_code));
        if (ctx.reason) body.append(node('p',visible(ctx.reason),'gap'));
        if (ctx.role==='Workload evidence' && ctx.status==='ok') {
          const fields=workloadFields(ctx.stdout || '');
          if (fields) body.append(fields);
        }
        raw(body,'stdout',new TextEncoder().encode(ctx.stdout || ''));
        if (ctx.stderr) raw(body,'stderr',new TextEncoder().encode(ctx.stderr));
        return body;
      }));
    }
    for (const [key,name] of [['pin','Pin lookup'],['pin_read','Read-only pin metadata'],['pin_directory','Pin directory scan'],
      ['programs','Program listing'],['program_refs','Direct kernel program reference queries'],['maps','Map listing']]) {
      const record=o.sources[key];
      if (!record) continue;
      container.append(disclosure(name+' · '+record.status,()=>{
        const body=node('div',undefined,'source-body');
        body.append(node('p',visible(record.method ? [record.method.reader, record.method.operation, record.method.path].filter(Boolean).join(' · ') : record.argv.join(' ')),'command'),
          node('p',stampFull(record.started_at)+' to '+stampFull(record.finished_at)),
          node('p','Exit status '+(record.exit_code ?? 'unknown')));
        if (record.reason || record.error) body.append(node('p',visible(record.reason || record.error),'gap'));
        for(const stream of ['stdout','stderr']) {
          if (!record[stream+'_complete']) body.append(node('p','Incomplete '+stream,'gap'));
          raw(body,stream,byteArray(record[stream+'_b64']));
        }
        return body;
      }));
    }
    container.append(disclosure('Observation identity and scope',()=>{
      const dl=node('dl',undefined,'pairs');pair(dl,'Observation ID',o.id);
      pair(dl,'Machine ID',o.machine_id || 'Unknown');pair(dl,'Boot ID',o.boot_id || 'Unknown');
      pair(dl,'Mount namespace',o.mount_namespace || 'Unknown');
      pair(dl,'Started',stampFull(o.started_at));pair(dl,'Ended',stampFull(o.finished_at));return dl;
    }));
    return container;
  }
  function updateInvestigation() {
    if (!entry('before')) return;
    renderFinding();
    const sides = entry('after') ? ['before','after'] : ['before'];
    $('bindings').replaceChildren(...sides.map(s=>card(entry(s),s)));
    const key=JSON.stringify(sides.map(s=>[entry(s).view.id,(entry(s).contexts || []).map(c=>[c.role,c.source,c.label])]));
    if (shownSources!==key) {
      shownSources=key;
      revokeUrls();
      $('source-list').replaceChildren(...sides.map(s=>sourcePane(entry(s),s)));
    }
  }
  function render() {
    const empty=!entry('before');
    $('workspace').hidden=empty; $('empty').hidden=!empty;
    setFileControls(loading);
    const n=model.observations.length;
    $('workspace-summary').textContent=n ? n+' saved observation'+(n===1?'':'s') : '';
    if (!empty) { renderWindows();renderInventory();updateInvestigation(); }
  }
  function setFileControls(busy) {
    loading=busy;
    $('open-files').disabled=busy;
    $('open-empty').disabled=busy;
    $('save-workspace').disabled=busy || !entry('before');
    $('attach-native').disabled=busy || !entry('before');
  }
  async function main() {
    model=await window.MapFiles.initial(); restore(model.selection || {}); render();
    for(const side of ['before','after']) $('window-'+side).addEventListener('change',e=>{
      const selected=e.target.value || null;
      if(sel[side]!==selected) sel[slot(side)]=null;
      sel[side]=selected;
      if(!sel.after || sel.after===sel.before) {sel.after=null;sel.afterProgram=null;sel.listSide='before';}
      limit=pageSize;message('');render();
    });
    for(const kind of ['maps','programs']) $('list-'+kind).addEventListener('click',()=>{
      sel.listKind=kind;limit=pageSize;renderInventory();
    });
    $('map-search').addEventListener('input',e=>{sel.query=e.target.value;limit=pageSize;renderInventory();});
    $('list-window').addEventListener('change',e=>{sel.listSide=e.target.value;limit=pageSize;renderInventory();});
    $('more-objects').addEventListener('click',()=>{limit+=pageSize;renderInventory();});
    for(const id of ['open-files','open-empty']) $(id).addEventListener('click',()=>$('add-files').click());
    $('add-files').addEventListener('change',async e=>{
      const files=Array.from(e.target.files);e.target.value='';
      if (!files.length || loading) return;
      setFileControls(true);
      try {
        const wasEmpty=!model.observations.length;
        const result=await window.MapFiles.add(files,model);
        model=result.model;
        if (wasEmpty) restore(model.selection || {});
        render();
        message('Files opened. Select an observation to change the current view.');
      } catch(error) { message('Could not open files. '+visible(error.message),true); }
      finally {setFileControls(false);}
    });
    $('attach-native').addEventListener('click',async()=>{
      if (loading) return;
      setFileControls(true);
      try {
        const result=await window.MapFiles.attach(model,sel[sel.listSide]);
        if (result) { model=result.model;render();message('Native output attached. Review its program roles and original evidence.'); }
      } catch(error) { message('Could not attach native output. '+visible(error.message),true); }
      finally {
        setFileControls(false);
        $('attach-native').focus({preventScroll:true});
      }
    });
    $('save-workspace').addEventListener('click',async()=>{
      if (loading) return;
      setFileControls(true);
      try {await window.MapFiles.save(model,{...sel}); message('Workspace saved with this selection.');}
      catch(error){message('Could not save workspace. '+visible(error.message),true);}
      finally {setFileControls(false);}
    });
  }
  main().catch(error=>message('Could not open this workspace. '+visible(error.message),true));
})();
