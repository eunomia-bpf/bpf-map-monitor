// Add a native file to the observation chosen by the operator. Nothing is executed.
window.MapAttach = (() => {
  const methods = [
    ['cgroup','Cgroup attachments (bpftool JSON)','Cgroup path','/sys/fs/cgroup/…'],
    ['loader','XDP program chain (xdp-loader status)','Interface name','Interface name'],
    ['net','XDP interface (bpftool JSON)','Interface name','Interface name'],
    ['pin','Pinned program (bpftool JSON)','Program pin path','/sys/fs/bpf/…'],
    ['workload','Application or workload evidence','Evidence label','Request log or counter reading']
  ];
  function element(tag, text) {
    const e=document.createElement(tag);
    if (text !== undefined) e.textContent=text;
    return e;
  }
  function open(model,id,addRecords) {
    if (!model.observations.length) return Promise.resolve(null);
    return new Promise(resolve => {
      const dialog=element('dialog');
      dialog.className='native-dialog';
      dialog.setAttribute('aria-labelledby','native-title');
      const form=element('form');
      const title=element('h2','Attach native output');
      title.id='native-title';
      form.append(title,element('p','Choose the observation this file belongs to. For command output, supply stdout and identify the command, time and exit code from your own records. The file does not include stderr.'));
      function field(caption, control) {
        const label=element('label');
        const text=element('span',caption);
        label.append(text,control); form.append(label); return text;
      }
      const windowPick=element('select');
      for (const item of model.observations)
        windowPick.add(new Option(item.label+' · '+item.view.node+' · '+item.view.started_at+' · '+item.view.id.slice(0,8),item.view.id));
      windowPick.value=id||model.observations[0].view.id;
      field('Observation',windowPick);
      const kind=element('select');
      methods.forEach(([key,label])=>kind.add(new Option(label,key)));
      field('Source format',kind);
      const target=element('input'); target.required=true; target.maxLength=1024;
      const targetLabel=field('Target',target);
      const upload=element('input'); upload.type='file'; upload.required=true;
      field('Original file (UTF-8 text or JSON)',upload);
      const time=element('input'); time.placeholder='Unknown if omitted'; time.maxLength=512;
      field('Original read time or clock',time);
      const exit=element('input'); exit.type='number'; exit.min='-65535'; exit.max='65535';
      exit.step='1'; exit.placeholder='Leave blank if unknown';
      const exitLabel=field('Original command exit code',exit).parentElement;
      const help=element('p','Program choices require a recognized output and a successful recorded command. An unknown exit code keeps the file as supporting evidence.');
      const commandPreview=element('code');
      const commandFor = () => {
        const arg=target.value.trim() || 'TARGET';
        return {cgroup:['bpftool','-j','cgroup','show',arg],net:['bpftool','-j','net','show','dev',arg],
          loader:['xdp-loader','status',arg],pin:['bpftool','-j','prog','show','pinned',arg]}[kind.value];
      };
      function showKind(){
        const [, ,label,placeholder]=methods.find(([key])=>key===kind.value);
        targetLabel.textContent=label; target.placeholder=placeholder;
        exitLabel.hidden=help.hidden=commandPreview.hidden=kind.value==='workload';
        commandPreview.textContent=commandFor()?.join(' ') || '';
      }
      target.addEventListener('input',showKind);
      kind.addEventListener('change',showKind); showKind();
      const error=element('p'); error.setAttribute('role','alert'); error.hidden=true;
      const btns=element('div'); btns.className='native-actions';
      const close=element('button','Cancel'); close.type='button';
      const submit=element('button','Attach file'); submit.type='submit'; submit.className='primary';
      btns.append(close,submit);form.append(commandPreview,help,error,btns);dialog.append(form); document.body.append(dialog);
      const prior=document.activeElement;
      let result=null, busy=false;
      dialog.addEventListener('close',()=>{dialog.remove(); prior?.focus();resolve(result);},{once:true});
      close.addEventListener('click',()=>dialog.close());
      form.addEventListener('submit',async event=>{
        event.preventDefault();
        if (busy) return;
        busy=true; submit.disabled=true;
        try {
          const file=upload.files[0];
          if (!file || file.size>128*1024) throw Error('Choose a source file of at most 128 KiB.');
          const raw=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(await file.arrayBuffer());
          const arg=target.value.trim(), observed=windowPick.value;
          if (!arg) throw Error('Provide a target or evidence label.');
          const clock=time.value.trim() ? 'Supplied read time: '+time.value.trim() : 'Original read time not supplied.';
          const source=kind.value==='workload' ? file.name+' (user-associated file)' :
            file.name+' (user-associated stdout; command format and target supplied by operator; exact invocation and stderr not recorded)';
          const base={observation_id:observed,source,clock};
          let body;
          if (kind.value==='workload' || exit.value==='') {
            const label=kind.value==='workload' ? arg : commandFor().join(' ')+' (exit status unknown)';
            body={...base,schema:'bpf-map-monitor/related-evidence/v1',label,text:raw};
          } else {
            body={...base,schema:'bpf-map-monitor/program-context/v1',argv:commandFor(),
              exit_code:Number(exit.value),stdout:raw,stderr:''};
          }
          const added=await addRecords([{body}],model);
          if (dialog.open) { result=added; dialog.close(); }
        } catch(err){error.hidden=false;error.textContent=err.message;}
        finally {busy=false;submit.disabled=false;}
      });
      dialog.showModal();
    });
  }
  return {open};
})();
