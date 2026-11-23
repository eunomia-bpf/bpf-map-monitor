// Validate structural depth and duplicate object keys before parsing native evidence.
window.MapJSON = (() => {
  function parse(text, reviver) {
    const stack = [];
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (c === '{' || c === '[') {
        if (stack.length >= 32) throw Error('JSON nesting exceeds the input limit.');
        stack.push(c === '{' ? new Set() : null);
      } else if (c === '}' || c === ']') {
        stack.pop();
      } else if (c === '"') {
        const start = i;
        for (i++; i < text.length && text[i] !== '"'; i++) {
          if (text[i] === '\\') i++;
        }
        let next = i + 1;
        while (next < text.length && ' \r\n\t'.includes(text[next])) next++;
        if (text[next] === ':' && stack.at(-1) instanceof Set) {
          const key = JSON.parse(text.slice(start, i + 1));
          if (stack.at(-1).has(key)) throw Error('Duplicate key in JSON evidence.');
          stack.at(-1).add(key);
        }
      }
    }
    return JSON.parse(text, reviver);
  }

  function canonical(value) {
    if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
    if (value && typeof value === 'object') {
      return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
    }
    return JSON.stringify(value);
  }
  return {parse, canonical};
})();
