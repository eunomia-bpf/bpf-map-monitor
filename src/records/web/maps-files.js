// Import original observation files locally, and save a portable copy of this workspace.
window.MapFiles = (() => {
  const MiB = 1024 * 1024;
  const nativeSchema = 'bpf-map-monitor/map-observation/v1';
  const pinSchema = 'bpf-map-monitor/map-observation/v2';
  const refsSchema = 'bpf-map-monitor/map-observation/v3';
  const rustSchema = 'bpf-map-monitor/map-observation/v5';
  const directorySchema = 'bpf-map-monitor/map-observation/v6';
  const inventorySchema = 'bpf-map-monitor/map-observation/v4';
  const programSchema = 'bpf-map-monitor/program-context/v1';
  const workloadSchema = 'bpf-map-monitor/related-evidence/v1';
  const utf8 = new TextEncoder();
  const decode = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});
  const originals = new WeakMap();
  let shell;

  function requireFact(ok, message) {
    if (!ok) throw Error(message);
  }
  function shape(obj, fields) {
    return obj && typeof obj === 'object' && !Array.isArray(obj) &&
      Object.keys(obj).length === fields.length && fields.every(k => Object.hasOwn(obj, k));
  }
  function bytes64(s) {
    requireFact(typeof s === 'string' && s.length <= 4 * Math.ceil(MiB / 3) &&
      s.length % 4 === 0 && !/[^A-Za-z0-9+/=]/.test(s), 'Invalid native stream encoding.');
    const data = atob(s);
    requireFact(data.length <= MiB, 'Native stream exceeds 1 MiB.');
    return Uint8Array.from(data, c => c.charCodeAt(0));
  }
  function utcKey(s) {
    const match = typeof s === 'string' && /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,6}))?Z$/.exec(s);
    requireFact(match && !s.startsWith('0000'), 'Invalid UTC observation time.');
    const date = new Date(match[1] + 'Z');
    requireFact(Number.isFinite(date.getTime()) && date.toISOString().slice(0,19) === match[1],
      'Invalid UTC observation time.');
    return match[1] + '.' + (match[2] || '').padEnd(6,'0') + 'Z';
  }
  function printable(s) {
    return typeof s === 'string' && !/[\p{C}\p{Zl}\p{Zp}]/u.test(s) &&
      ![...s].some(c => c !== ' ' && /\p{Zs}/u.test(c));
  }
  const identity = {
    machine_id: /^[a-f0-9]{32}$/,
    boot_id: /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/,
    mount_namespace: /^mnt:\[\d+\]$/
  };
  function checkIdentity(obj) {
    requireFact(shape(obj, ['node', ...Object.keys(identity)]) && printable(obj.node) &&
      [...obj.node].length <= 255, 'Invalid observation identity.');
    for (const [key, pattern] of Object.entries(identity)) {
      requireFact(obj[key] === null || (typeof obj[key] === 'string' && pattern.test(obj[key])),
        'Invalid ' + key + ' in observation.');
    }
  }
  const objectId = n => Number.isInteger(n) && n > 0 && n < 4294967296;
  function nativeRows(role, raw) {
    let rows = MapJSON.parse(decode.decode(raw));
    if (role === 'pin' && rows && !Array.isArray(rows)) rows = [rows];
    requireFact(Array.isArray(rows) && (role !== 'pin' || rows.length === 1), 'Unexpected native result shape.');
    const seen = new Set();
    for (const row of rows) {
      requireFact(row && objectId(row.id) && !seen.has(row.id) &&
        (objectId(row.type) || (printable(row.type) && row.type.length > 0)) &&
        (!Object.hasOwn(row,'name') || typeof row.name === 'string'), 'Invalid native object identity.');
      seen.add(row.id);
      if (role === 'programs' && Object.hasOwn(row,'map_ids')) {
        requireFact(Array.isArray(row.map_ids) && row.map_ids.every(objectId), 'Invalid program map references.');
      }
      if (role === 'programs') delete row.map_refs_check;
      delete row.pin_paths;
      delete row.pin_name;
    }
    return rows;
  }
  function directReferences(data, programs) {
    const rows = MapJSON.parse(decode.decode(data));
    requireFact(Array.isArray(rows) && rows.length === Math.min(4096, programs.length),
      'Program reference records do not cover the requested IDs.');
    const requested = programs.length <= 4096 ? programs : [...programs].sort((a,b) =>
      Number(Object.hasOwn(a, 'map_ids')) - Number(Object.hasOwn(b, 'map_ids')));
    let total = 0;
    for (const [i, row] of rows.entries()) {
      requireFact(row && row.id === requested[i].id, 'Program reference record does not match its requested ID.');
      if (shape(row, ['id', 'error', 'errno'])) {
        requireFact(printable(row.error) && row.error.length > 0 && [...row.error].length <= 256 &&
          (row.errno === null || (Number.isInteger(row.errno) && row.errno >= 1 && row.errno <= 4095)),
          'Invalid program reference query error.');
      } else {
        requireFact(shape(row, ['id', 'tag', 'map_ids']) && typeof row.tag === 'string' &&
          /^[a-f0-9]{16}$/.test(row.tag) && Array.isArray(row.map_ids) && row.map_ids.every(objectId),
          'Invalid program reference list.');
        total += row.map_ids.length;
      }
    }
    requireFact(total <= 32768, 'Program references exceed the sample budget.');
    return rows;
  }
  function applyReferences(programs, rows, failure) {
    const byId = new Map(rows.map(row => [row.id, row]));
    for (const program of programs) {
      const row = byId.get(program.id);
      let reason = failure;
      if (!row) reason ||= 'program check limit reached';
      else if (row.error) reason = row.error;
      else if (program.tag != null && row.tag !== program.tag) reason = 'program tag changed between listing and direct query';
      else program.map_ids = row.map_ids;
      program.map_refs_check = {status:reason ? 'unavailable' : 'verified', reason};
    }
  }
  function sourceError(value) {
    return shape(value, ['message','errno']) && printable(value.message) && value.message.length > 0 &&
      [...value.message].length <= 256 && (value.errno === null ||
      (Number.isInteger(value.errno) && value.errno > 0 && value.errno <= 4095));
  }
  const mapDimensions = ['flags','bytes_key','bytes_value','max_entries','ifindex','btf_id','btf_key_type_id','btf_value_type_id'];
  const wideFields = ['netns_dev','netns_ino','map_extra','bytes_memlock'];
  const uint32 = v => Number.isInteger(v) && v >= 0 && v < 4294967296;
  const shortText = (v,n) => printable(v) && v.length > 0 && [...v].length <= n;
  function inventoryMetadata(meta, id, role) {
    const keys = ['id','type','type_number','name', ...(role === 'maps' ?
      [...mapDimensions,...wideFields,'frozen','owner_prog_type','owner_jited'] : ['tag','map_ids','name_source','short_name'])];
    requireFact(meta && typeof meta === 'object' && !Array.isArray(meta) && meta.id === id &&
      uint32(meta.type_number) && (shortText(meta.type,128) || meta.type === meta.type_number) &&
      Object.keys(meta).every(k => keys.includes(k)), 'Invalid kernel object metadata.');
    requireFact(!Object.hasOwn(meta,'name') || meta.name === '' || shortText(meta.name,1024), 'Invalid kernel object name.');
    if (role === 'maps') {
      requireFact(mapDimensions.every(k => !Object.hasOwn(meta,k) || uint32(meta[k])) &&
        (!Object.hasOwn(meta,'frozen') || meta.frozen === 0 || meta.frozen === 1) &&
        (!Object.hasOwn(meta,'owner_prog_type') || shortText(meta.owner_prog_type,128) || uint32(meta.owner_prog_type)) &&
        (!Object.hasOwn(meta,'owner_jited') || typeof meta.owner_jited === 'boolean'), 'Invalid kernel map dimensions or flags.');
      for (const k of wideFields) if (Object.hasOwn(meta,k)) {
        const v = meta[k];
        if (typeof v === 'bigint') {
          requireFact(v >= 0n && v <= 0xffffffffffffffffn, 'Invalid 64-bit kernel map metadata.');
          meta[k] = String(v);
        } else requireFact(Number.isSafeInteger(v) && v >= 0, 'Invalid 64-bit kernel map metadata.');
      }
    } else {
      requireFact(!Object.hasOwn(meta,'tag') || (typeof meta.tag === 'string' && /^[0-9a-f]{16}$/.test(meta.tag)),
        'Invalid program tag.');
      requireFact(Object.hasOwn(meta,'name') === Object.hasOwn(meta,'name_source') &&
        [undefined,'kernel','btf'].includes(meta.name_source) &&
        Object.hasOwn(meta,'short_name') === (meta.name_source === 'btf') &&
        (meta.name_source !== 'btf' || (shortText(meta.short_name,15) && meta.name.startsWith(meta.short_name))),
        'Invalid program name source.');
    }
    return {...meta};
  }
  function inventoryRows(role, data) {
    const scan = MapJSON.parse(decode.decode(data), (key,value,context) => {
      if (wideFields.includes(key) && typeof value === 'number' && !Number.isSafeInteger(value)) {
        requireFact(context?.source && /^\d{1,20}$/.test(context.source), 'Cannot verify this 64-bit kernel map field.');
        return BigInt(context.source);
      }
      return value;
    });
    requireFact(shape(scan, ['role','stop','error','rows']) && scan.role === role &&
      ['end','error','time_limit','object_limit','byte_limit'].includes(scan.stop) &&
      (scan.stop === 'error' ? sourceError(scan.error) : scan.error === null) &&
      Array.isArray(scan.rows) && scan.rows.length <= 4096, 'Invalid kernel inventory result.');
    let previous = 0, gaps = 0, references = 0;
    const rows = scan.rows.map(row => {
      requireFact(row && objectId(row.id) && row.id > previous, 'Kernel inventory IDs are out of order.');
      previous = row.id;
      if (row.state !== 'read') {
        requireFact(shape(row, ['id','state','error']) && ['vanished','unreadable'].includes(row.state) &&
          sourceError(row.error) && (row.state === 'vanished') === (row.error.errno === 2), 'Invalid object metadata error.');
        gaps++;
        const result = {id:row.id, metadata_state:row.state, metadata_error:row.error.message};
        if (role === 'programs') result.map_refs_check = {status:'unavailable', reason:row.error.message};
        return result;
      }
      const meta = row.metadata;
      const refsError = Object.hasOwn(row, 'refs_error');
      requireFact(shape(row, refsError ? ['id','state','metadata','refs_error'] : ['id','state','metadata']),
        'Invalid kernel object record.');
      const result = inventoryMetadata(meta, row.id, role);
      if (role === 'programs') {
        if (refsError) {
          requireFact(!Object.hasOwn(meta,'map_ids') && sourceError(row.refs_error), 'Invalid reference error.');
          result.map_refs_check = {status:'unavailable', reason:row.refs_error.message};
        } else {
          requireFact(Array.isArray(meta.map_ids) && meta.map_ids.every(objectId), 'Invalid direct program references.');
          references += meta.map_ids.length;
          requireFact(references <= 32768, 'Program references exceed the sample budget.');
          result.map_refs_check = {status:'verified', reason:null};
        }
      } else requireFact(!refsError && !Object.hasOwn(meta,'map_ids'), 'Unexpected map reference fields.');
      return result;
    });
    const status = scan.stop === 'error' && !rows.length ? 'unavailable'
      : scan.stop !== 'end' || gaps ? 'partial' : 'ok';
    const limits = {byte_limit:'Inventory output limit reached.', object_limit:'Inventory object limit reached.',
      time_limit:'Inventory time limit reached.'};
    const reasons = [scan.error?.message || limits[scan.stop]];
    if (gaps) reasons.push(gaps + ' enumerated object(s) could not be inspected.');
    return {rows, coverage:{status, reason:reasons.filter(Boolean).join(' ') || null, backend:'libbpf', stop:scan.stop,
      enumerated:rows.length, unreadable:gaps}};
  }
  function pythonCommand(source, module, ...args) {
    const python = source?.argv?.[0];
    requireFact(printable(python) && python.startsWith('/') && python.length <= 4096, 'Invalid inventory worker path.');
    return [python, '-I', '-m', 'bpf_map_monitor.' + module, ...args];
  }
  function pinPath(path) {
    return typeof path === 'string' && path.startsWith('/') && utf8.encode(path).length <= 4095 &&
      !/[\p{Cc}\p{Cs}]/u.test(path) &&
      (path === '/' || path.slice(1).split('/').every(s => s && s !== '.' && s !== '..'));
  }
  // Rust orders UTF-8 paths by Unicode scalar value, including non-BMP characters.
  function pathOrder(a, b) {
    const right = b[Symbol.iterator]();
    for (const c of a) {
      const next = right.next();
      if (next.done) return 1;
      if (c !== next.value) return c.codePointAt(0) - next.value.codePointAt(0);
    }
    return right.next().done ? 0 : -1;
  }
  function pinDirectory(data, root, src) {
    const scan = MapJSON.parse(decode.decode(data)), invalid = 'Invalid pin directory result.';
    requireFact(shape(scan,['bindings','visited','unreadable','stop']) && Array.isArray(scan.bindings) &&
      uint32(scan.visited) && scan.visited <= 4096 && uint32(scan.unreadable) &&
      scan.bindings.length + scan.unreadable <= scan.visited &&
      ['end','entry_limit','time_limit','byte_limit'].includes(scan.stop), invalid);
    const prefix = root === '/' ? '/' : root + '/';
    let previous = '';
    for (const binding of scan.bindings) {
      requireFact(shape(binding,['id','path']) && objectId(binding.id) && pinPath(binding.path) &&
        binding.path !== root && binding.path.startsWith(prefix) && pathOrder(previous,binding.path) < 0, invalid);
      previous = binding.path;
    }
    const {stop,visited,unreadable} = scan;
    Object.assign(src,{stop,visited,unreadable,status:stop === 'end' && !unreadable ? 'ok' : 'partial'});
    if (src.status === 'partial') src.reason = 'Pin directory scan: ' + stop + ', ' + unreadable + ' unreadable entries.';
    return scan.bindings;
  }
  function associatePins(view, bindings) {
    if (!view.scope_verified || !view.time_verified) return;
    const ids = new Map(), paths = new Map();
    function add(path,id) {
      if (!pinPath(path)) return;
      ids.set(path,ids.has(path) && ids.get(path) !== id ? null : id);
    }
    if (view.pinned_map) add(view.pin_path,view.pinned_map.id);
    for (const row of view.maps) {
      if (Array.isArray(row.pinned)) for (const path of row.pinned) add(path,row.id);
    }
    for (const {id,path} of bindings) add(path,id);
    for (const [path,id] of ids) {
      if (id === null) continue;
      if (!paths.has(id)) paths.set(id,[]);
      paths.get(id).push(path);
    }
    for (const row of [...view.maps,view.pinned_map]) {
      if (!row || row.metadata_state || !paths.has(row.id)) continue;
      row.pin_paths = paths.get(row.id).sort(pathOrder);
      const names = new Set(row.pin_paths.map(path => path.split('/').pop()).filter(Boolean));
      if (names.size === 1 && (!row.name || utf8.encode(row.name).length === 15)) row.pin_name = [...names][0];
    }
  }
  async function viewFrom(envelope) {
    requireFact(shape(envelope, ['id','observation']) && typeof envelope.id === 'string' &&
      /^[0-9a-f]{64}$/.test(envelope.id), 'Expected a saved map observation.');
    const b = envelope.observation;
    requireFact(shape(b,['schema','started_at','finished_at','pin_path','before','after','sources']) &&
      [nativeSchema, pinSchema, refsSchema, inventorySchema, rustSchema, directorySchema].includes(b.schema), 'Unsupported map observation format.');
    requireFact(globalThis.crypto?.subtle, 'Open this file locally or over HTTPS to verify observation IDs.');
    const hash = await crypto.subtle.digest('SHA-256', utf8.encode(MapJSON.canonical(b)));
    const digest = Array.from(new Uint8Array(hash), n => n.toString(16).padStart(2,'0')).join('');
    requireFact(digest === envelope.id, 'Observation ID does not match its source bytes.');
    checkIdentity(b.before);
    checkIdentity(b.after);
    const rust = b.schema === rustSchema || b.schema === directorySchema;
    const inProcess = rust && b.sources?.maps?.method !== undefined;
    const inventory = b.schema === inventorySchema || inProcess;
    const cmds = inProcess ? {maps:{reader:'libbpf',operation:'enumerate-maps'},
      programs:{reader:'libbpf',operation:'enumerate-programs'}} : inventory ? {maps:pythonCommand(b.sources?.maps, 'native_inventory', 'maps'),
      programs:pythonCommand(b.sources?.maps, 'native_inventory', 'programs')} : {maps:['bpftool','-j','-n','map','show'], programs:['bpftool','-j','-n','prog','show']};
    if (b.pin_path !== null) {
      requireFact(printable(b.pin_path) && b.pin_path.startsWith('/') && utf8.encode(b.pin_path).length <= 1024,
        'Invalid map pin path.');
      if (rust && (inProcess || b.sources?.pin_read)) cmds.pin_read = {reader:'libbpf',operation:'read-pin',path:b.pin_path};
      else if (inventory) cmds.pin_read = pythonCommand(b.sources?.maps, 'pin_metadata', b.pin_path);
      else cmds.pin = [...cmds.maps, 'pinned', b.pin_path];
    }
    if (b.schema === pinSchema || (b.schema === refsSchema && b.sources?.pin_read)) {
      const python = b.sources?.pin_read?.argv?.[0];
      requireFact(cmds.pin && typeof python === 'string' && python.startsWith('/') &&
        printable(python) && python.length <= 4096, 'Invalid read-only pin source.');
      cmds.pin_read = [python,'-I','-m','bpf_map_monitor.pin_metadata',b.pin_path];
    }
    if (rust && !inProcess && b.sources?.program_refs) cmds.program_refs = {reader:'libbpf',operation:'program-map-ids'};
    if (b.schema === refsSchema) {
      const argv = b.sources?.program_refs?.argv;
      requireFact(Array.isArray(argv) && argv.length === 6 && [argv[0], argv[5]].every(
        s => printable(s) && s.startsWith('/') && s.length <= 4096) && argv[5].endsWith('/program-ids.json'),
        'Invalid program reference source.');
      cmds.program_refs = [argv[0], '-I', '-m', 'bpf_map_monitor.program_refs', '--ids-file', argv[5]];
    }
    if (b.schema === directorySchema) {
      const path = b.sources?.pin_directory?.method?.path;
      requireFact(pinPath(path), 'Invalid pin directory.');
      cmds.pin_directory = {reader:'libbpf',operation:'scan-pin-directory',path};
    }
    requireFact(shape(b.sources, Object.keys(cmds)), 'Missing or unexpected native source records.');
    const v = {...b, id: digest, node:b.before.node, maps:[], programs:[], pinned_map:null, issues:[], sources:{}};
    for (const key of Object.keys(identity)) {
      v[key] = b.before[key] === b.after[key] ? b.before[key] : null;
      if (v[key] === null) v.issues.push(key + ' missing or changed during the observation');
    }
    v.scope_verified = !v.issues.length;
    const timingGaps = [];
    let pinBindings = [];
    const finish = utcKey(b.finished_at);
    let previous = utcKey(b.started_at);
    for (const [role, argv] of Object.entries(cmds)) {
      const rec = b.sources[role];
      if (role === 'pin_read' && cmds.pin) requireFact(v.sources.pin.exit_code !== 0, 'Unexpected read-only pin source.');
      const method = Array.isArray(argv) ? 'argv' : 'method';
      requireFact(shape(rec,[method,'started_at','finished_at','exit_code','failure','error','stdout_b64','stderr_b64',
        'stdout_complete','stderr_complete']) && MapJSON.canonical(rec[method]) === MapJSON.canonical(argv) &&
        (rec.exit_code === null || (Number.isInteger(rec.exit_code) && Math.abs(rec.exit_code) <= 65535)) &&
        ['error','failure'].every(k => rec[k] === null || (typeof rec[k] === 'string' && [...rec[k]].length <= 512)) &&
        typeof rec.stdout_complete === 'boolean' && typeof rec.stderr_complete === 'boolean', 'Invalid native command receipt.');
      const start = utcKey(rec.started_at), end = utcKey(rec.finished_at);
      if (!(previous <= start && start <= end && end <= finish)) timingGaps.push(role);
      previous = end;
      const data = bytes64(rec.stdout_b64);
      const stderr = bytes64(rec.stderr_b64);
      const src = {...rec, status:'unavailable', reason:rec.failure};
      if (role === 'program_refs') requireFact(v.programs.length, 'Program reference source requires an observed program listing.');
      if (rec.exit_code === 0 && rec.failure === null && rec.error === null && rec.stdout_complete && rec.stderr_complete) {
        try {
          if (role === 'pin_directory') {
            pinBindings = pinDirectory(data,argv.path,src);
          } else if (inventory && (role === 'maps' || role === 'programs')) {
            const {rows, coverage} = inventoryRows(role, data);
            v[role] = rows;
            Object.assign(src, coverage);
          } else {
            const rows = role === 'program_refs' ? directReferences(data, v.programs) : nativeRows(role === 'pin_read' ? 'pin' : role, data);
            if (role === 'program_refs') applyReferences(v.programs, rows, null);
            else if (role === 'pin' || role === 'pin_read') v.pinned_map = rows[0];
            else v[role] = rows;
            src.status = 'ok';
          }
        } catch (err) {
          src.status = 'invalid'; src.reason = err.message;
        }
      }
      if (src.status !== 'ok') {
        if (!src.reason) src.reason = 'incomplete command evidence';
        if (role === 'program_refs' || role === 'pin_directory') {
          const message = new TextDecoder().decode(stderr.subarray(0,256)).trim();
          if (src.status === 'unavailable' && rec.exit_code && message && printable(message)) src.reason = message;
          if (role === 'program_refs') applyReferences(v.programs, [], src.reason);
        }
        const label = role === 'pin' && cmds.pin_read ? 'bpftool pin' : role;
        v.issues.push(label + ': ' + src.reason);
      }
      v.sources[role] = src;
    }
    v.time_verified = timingGaps.length === 0;
    if (!v.time_verified) v.issues.push('UTC times disagree with the sequential capture window: ' + timingGaps.join(', '));
    associatePins(v,pinBindings);
    return v;
  }

  async function addRecords(records, current) {
    const items = [...current.observations];
    const byId = new Map(items.map((item,i) => [item.view.id,i]));
    const added = [], contextRecords = [];
    for (const {body,label} of records) {
      if ([programSchema, workloadSchema].includes(body?.schema)) { contextRecords.push(body); continue; }
      const view = await viewFrom(body);
      if (!byId.has(view.id)) {
        requireFact(items.length < 24, 'A workspace supports up to 24 observations.');
        const item = {label,view,contexts:[]};
        originals.set(item,{label,envelope:body,contexts:[]});
        byId.set(view.id,items.length); items.push(item); added.push(view.id);
      }
    }
    for (const body of contextRecords) {
      const i = byId.get(body.observation_id);
      requireFact(i !== undefined, 'Add the observation associated with this evidence file.');
      const prev = items[i], prior = originals.get(prev);
      const record = MapContexts.parse(body,prev.view);
      if (prior.contexts.some(c => MapJSON.canonical(c) === MapJSON.canonical(body))) continue;
      const next = {...prev,contexts:[...prev.contexts,record]};
      originals.set(next,{...prior,contexts:[...prior.contexts,body]});
      items[i] = next;
    }
    const wire = items.map(x => originals.get(x));
    requireFact(wire.reduce((n,x) => n + 1 + x.contexts.length,0) <= 128 &&
      utf8.encode(JSON.stringify(wire)).length <= 32 * MiB + 64*1024,
      'Workspace exceeds its 128-file or 32 MiB limit.');
    return {model:{version:1,observations:items,selection:current.selection},added};
  }
  async function initial() {
    shell = document.documentElement.cloneNode(true);
    shell.querySelector('#maps-data').textContent = '';
    const stored = MapJSON.parse(document.getElementById('maps-data').textContent);
    requireFact(stored.version === 1 && Array.isArray(stored.items) && stored.items.length <= 24, 'Unsupported workspace.');
    const records = [];
    for (const item of stored.items) {
      requireFact(typeof item.label === 'string' && Array.isArray(item.contexts), 'Invalid workspace file record.');
      records.push({body:item.envelope,label:item.label}, ...item.contexts.map(body => ({body})));
    }
    const result = await addRecords(records,{observations:[],selection:stored.selection});
    return result.model;
  }
  async function add(files, model) {
    const inputs = Array.from(files);
    requireFact(inputs.length <= 128 && inputs.reduce((n,f) => n+f.size,0) <= 32 * MiB,'Select up to 128 files and 32 MiB at a time.');
    const records = [];
    for (const file of inputs) {
      requireFact(file.size <= 14*MiB, 'Observation file exceeds 14 MiB.');
      const body = MapJSON.parse(decode.decode(await file.arrayBuffer()));
      if (body?.schema === programSchema || body?.schema === workloadSchema)
        requireFact(file.size <= 2*MiB, 'Context file exceeds 2 MiB.');
      records.push({body,label:file.name});
    }
    return addRecords(records,model);
  }
  function save(model, selection) {
    const page = shell.cloneNode(true);
    const wire = {version:1, items:model.observations.map(o=>originals.get(o)), selection};
    page.querySelector('#maps-data').textContent = JSON.stringify(wire).replaceAll('<','\\u003c')
      .replaceAll('>','\\u003e').replaceAll('&','\\u0026');
    const url = URL.createObjectURL(new Blob(['<!doctype html>\n',page.outerHTML],{type:'text/html;charset=utf-8'}));
    const link = document.createElement('a');
    link.href=url; link.download='map-investigation.html'; link.click();
    setTimeout(()=>URL.revokeObjectURL(url),30000);
  }
  return {initial,add,save,utcKey,attach:(model,id)=>MapAttach.open(model,id,addRecords)};
})();
