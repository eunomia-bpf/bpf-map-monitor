/* Extract named program candidates from recorded readers. No stored command runs. */
(() => {
  'use strict';
  const programSchema = 'bpf-map-monitor/program-context/v1';
  const relatedSchema = 'bpf-map-monitor/related-evidence/v1';
  const streamLimit = 128 * 1024;
  const encoder = new TextEncoder();

  function requireValue(ok, message) {
    if (!ok) throw new Error(message);
  }
  function text(value, limit = 1024, stream = false) {
    requireValue(typeof value === 'string' && encoder.encode(value).length <= limit,
      'Invalid or oversized context text');
    requireValue(stream || (value && !/[\p{C}\p{Z}]/u.test(value.replace(/ /g, ''))),
      'Empty or nonprintable context label');
    return value;
  }
  const validId = id => Number.isInteger(id) && id > 0 && id < 4294967296;
  function candidate(row, role) {
    requireValue(row && typeof row === 'object' && validId(row.id), 'Invalid program ID');
    const name = Object.hasOwn(row, 'name') ? row.name : '';
    return {id: row.id, name: name === '' ? '' : text(name, 255), role: text(role, 128)};
  }
  function identify(command) {
    const program = command[0].split('/').pop();
    const args = command.slice(1);
    if (program === 'xdp-loader' && args.length === 2 && args[0] === 'status') {
      return ['XDP loader chain', args[1]];
    }
    if (program === 'bpftool') {
      const flags = [];
      while (args[0] === '-j' || args[0] === '-n') flags.push(args.shift());
      requireValue(flags.includes('-j'), 'bpftool program context requires JSON output');
      const label = args.pop();
      const operation = JSON.stringify(args);
      if (operation === '["cgroup","show"]' && label.startsWith('/')) return ['Cgroup attachment', label];
      if (operation === '["net","show","dev"]') return ['XDP interface attachment', label];
      if (operation === '["prog","show","pinned"]' && label.startsWith('/')) return ['Program pin', label];
    }
    throw new Error('Unsupported program context command');
  }
  function loader(stdout, label) {
    const lines = stdout.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    requireValue(lines.length >= 4 && lines[0] === 'CURRENT XDP PROGRAM STATUS:'
      && lines[1].replace(/\s+/g, ' ') === 'Interface Prio Program name Mode ID Tag Chain actions'
      && /^-+$/.test(lines[2]), 'Unrecognized XDP loader status header');
    const top = /^(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s+([\da-f]{16})$/i.exec(lines[3]);
    requireValue(top && top[1] === label, 'XDP interface did not match the requested interface');
    const programs = [candidate({id: Number(top[4]), name: top[2]},
      lines.length > 4 ? 'XDP dispatcher' : 'XDP interface program')];
    for (const line of lines.slice(4)) {
      const part = /^=>\s+\d+\s+(\S+)\s+(\d+)\s+([\da-f]{16})(?:\s+.*)?$/i.exec(line);
      requireValue(part, 'Unrecognized XDP component row');
      programs.push(candidate({id: Number(part[2]), name: part[1]}, 'XDP component'));
    }
    return programs;
  }
  function programs(role, label, stdout) {
    if (role === 'XDP loader chain') return loader(stdout, label);
    const rows = window.MapJSON.parse(stdout);
    if (role === 'Program pin') {
      requireValue(!Array.isArray(rows) || rows.length === 1, 'Expected one pinned program');
      return [candidate(Array.isArray(rows) ? rows[0] : rows, 'Pinned program')];
    }
    requireValue(Array.isArray(rows), 'Expected a native array');
    if (role === 'Cgroup attachment') return rows.map(row => candidate(row, row.attach_type));
    return rows.flatMap(group => {
      requireValue(group && Array.isArray(group.xdp), 'Missing XDP attachment list');
      return group.xdp.map(row => {
        requireValue(row && row.devname === label, 'XDP source did not match the interface');
        return candidate(row, 'XDP interface program');
      });
    });
  }
  function parse(body, observation) {
    requireValue(body && (body.schema === programSchema || body.schema === relatedSchema),
      'Unsupported context format');
    const related = body.schema === relatedSchema;
    const keys = ['schema', 'observation_id', 'source', 'clock',
      ...(related ? ['label', 'text'] : ['argv','exit_code','stdout','stderr'])];
    requireValue(keys.length === Object.keys(body).length && keys.every(k => Object.hasOwn(body, k)),
      'Missing or unexpected context fields');
    requireValue(typeof body.observation_id === 'string' && /^[0-9a-f]{64}$/.test(body.observation_id)
      && body.observation_id === observation.id, 'Context does not match the observation ID');
    const result = {observation_id: body.observation_id, source: text(body.source), clock: text(body.clock),
      programs: [], status: 'ok', reason: null};
    if (related) return Object.assign(result, {label: text(body.label, 255), role: 'Workload evidence',
      command: [], exit_code: null, stdout: text(body.text, streamLimit, true), stderr: ''});
    requireValue(Array.isArray(body.argv) && body.argv.length > 0 && body.argv.length <= 12, 'Invalid context command');
    const command = body.argv.map(a => text(a));
    const [role, label] = identify(command);
    requireValue(Number.isInteger(body.exit_code) && Math.abs(body.exit_code) <= 65535, 'Invalid context exit code');
    Object.assign(result, {role, label, command, exit_code: body.exit_code,
      stdout: text(body.stdout, streamLimit, true), stderr: text(body.stderr, streamLimit, true)});
    if (body.exit_code !== 0) {
      result.status = 'unavailable';
      result.reason = `Command exited with status ${body.exit_code}.`;
    } else {
      try { result.programs = programs(role, label, result.stdout); }
      catch {
        result.status = 'invalid';
        result.reason = 'Program choices could not be read from the original output.';
      }
    }
    return result;
  }
  window.MapContexts = Object.freeze({parse});
})();
