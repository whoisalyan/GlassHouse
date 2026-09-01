(function(){

  const $ = (id) => document.getElementById(id);

  function fetchWithTimeout(url, opts, ms){
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), ms);
    return fetch(url, Object.assign({}, opts, { signal: controller.signal })).finally(() => clearTimeout(timer));
  }

  function clearEl(el){ if(el) el.textContent = ''; }

  function addKV(container, key, value, extraClass){
    const row = document.createElement('div');
    row.className = 'row' + (extraClass ? ' ' + extraClass : '');
    const k = document.createElement('span');
    k.className = 'k';
    k.textContent = key;
    const v = document.createElement('span');
    v.className = 'v';
    v.textContent = (value === undefined || value === null || value === '') ? '—' : value;
    row.appendChild(k);
    row.appendChild(v);
    container.appendChild(row);
  }

  /* ============================================================
     Password Generator & Strength Checker
     ============================================================ */
  (function(){
    const CHAR_SETS = {
      upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
      lower: 'abcdefghijklmnopqrstuvwxyz',
      numbers: '0123456789',
      symbols: '!@#$%^&*()-_=+[]{}<>?/.,;:~'
    };
    const AMBIGUOUS = /[l1IO0]/;

    // Rejection sampling against crypto.getRandomValues() so index selection has no modulo
    // bias — Math.random() is neither cryptographically strong nor evenly distributed enough
    // for this, which is exactly the kind of shortcut a real password generator shouldn't take.
    function secureRandomInt(maxExclusive){
      const range = Math.floor(0x100000000 / maxExclusive) * maxExclusive;
      let x;
      const buf = new Uint32Array(1);
      do{
        crypto.getRandomValues(buf);
        x = buf[0];
      } while(x >= range);
      return x % maxExclusive;
    }

    function buildPool(opts){
      let pool = '';
      if(opts.upper) pool += CHAR_SETS.upper;
      if(opts.lower) pool += CHAR_SETS.lower;
      if(opts.numbers) pool += CHAR_SETS.numbers;
      if(opts.symbols) pool += CHAR_SETS.symbols;
      if(opts.excludeAmbiguous) pool = pool.split('').filter(c => !AMBIGUOUS.test(c)).join('');
      return pool;
    }

    function generatePassword(length, opts){
      const pool = buildPool(opts);
      if(!pool) return '';
      let out = '';
      for(let i = 0; i < length; i++){
        out += pool[secureRandomInt(pool.length)];
      }
      return out;
    }

    const lengthInput = $('pwd-length');
    const lengthVal = $('pwd-length-val');
    if(lengthInput){
      lengthInput.addEventListener('input', () => { lengthVal.textContent = lengthInput.value; });
    }

    const genBtn = $('btn-generate');
    if(genBtn){
      genBtn.addEventListener('click', () => {
        const opts = {
          upper: $('pwd-upper').checked,
          lower: $('pwd-lower').checked,
          numbers: $('pwd-numbers').checked,
          symbols: $('pwd-symbols').checked,
          excludeAmbiguous: $('pwd-ambiguous').checked
        };
        const length = parseInt(lengthInput.value, 10) || 20;
        const pwd = generatePassword(length, opts);
        $('pwd-output').textContent = pwd || 'Select at least one character type above';
      });
    }

    const copyBtn = $('btn-copy-pwd');
    if(copyBtn){
      copyBtn.addEventListener('click', async () => {
        const text = $('pwd-output').textContent;
        if(!text || text.indexOf('Click generate') !== -1 || text.indexOf('Select at least') !== -1) return;
        try{
          await navigator.clipboard.writeText(text);
          const original = copyBtn.textContent;
          copyBtn.textContent = 'Copied';
          setTimeout(() => { copyBtn.textContent = original; }, 1500);
        }catch(e){
          copyBtn.textContent = 'Select & copy manually';
        }
      });
    }

    // ---- Strength checker (custom rule-based estimate, no third-party library) ----
    const COMMON_PASSWORDS = [
      'password', '123456', '12345678', 'qwerty', 'letmein', 'admin', 'welcome',
      'dragon', 'monkey', 'football', 'iloveyou', 'abc123', '123456789', 'password1',
      '111111', '123123', 'sunshine', 'princess', 'trustno1', 'starwars'
    ];

    function hasSequential(pwd){
      const lower = pwd.toLowerCase();
      const sequences = ['abcdefghijklmnopqrstuvwxyz', '0123456789', 'qwertyuiop'];
      for(const seq of sequences){
        for(let i = 0; i <= seq.length - 3; i++){
          const fwd = seq.slice(i, i + 3);
          const rev = fwd.split('').reverse().join('');
          if(lower.indexOf(fwd) !== -1 || lower.indexOf(rev) !== -1) return true;
        }
      }
      return false;
    }

    function hasRepeats(pwd){
      return /(.)\1\1/.test(pwd);
    }

    function estimateEntropyBits(pwd){
      let poolSize = 0;
      if(/[a-z]/.test(pwd)) poolSize += 26;
      if(/[A-Z]/.test(pwd)) poolSize += 26;
      if(/[0-9]/.test(pwd)) poolSize += 10;
      if(/[^a-zA-Z0-9]/.test(pwd)) poolSize += 32;
      if(poolSize === 0 || pwd.length === 0) return 0;
      return pwd.length * Math.log2(poolSize);
    }

    function scorePassword(pwd){
      if(!pwd) return { bits: 0, bucket: 0, hints: [] };
      let bits = estimateEntropyBits(pwd);
      const hints = [];
      const lower = pwd.toLowerCase();

      const isCommon = COMMON_PASSWORDS.some(p => lower === p || lower.indexOf(p) !== -1);
      if(isCommon){ bits = Math.min(bits, 15); hints.push('This contains a commonly used password or word — avoid it entirely.'); }

      if(hasSequential(pwd)){ bits -= 15; hints.push('Avoid sequential runs like "abc" or "123".'); }
      if(hasRepeats(pwd)){ bits -= 10; hints.push('Avoid repeating the same character three or more times in a row.'); }

      if(pwd.length < 12) hints.push('Use at least 12 characters — longer is the single biggest strength factor.');
      if(!/[A-Z]/.test(pwd)) hints.push('Add an uppercase letter.');
      if(!/[a-z]/.test(pwd)) hints.push('Add a lowercase letter.');
      if(!/[0-9]/.test(pwd)) hints.push('Add a number.');
      if(!/[^a-zA-Z0-9]/.test(pwd)) hints.push('Add a symbol (!, @, #, etc.).');

      bits = Math.max(0, bits);
      let bucket;
      if(bits < 28) bucket = 1;
      else if(bits < 46) bucket = 2;
      else if(bits < 66) bucket = 3;
      else if(bits < 86) bucket = 4;
      else bucket = 5;

      return { bits: Math.round(bits), bucket, hints };
    }

    const BUCKET_LABELS = ['', 'Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'];

    const checkInput = $('pwd-check-input');
    if(checkInput){
      checkInput.addEventListener('input', () => {
        const pwd = checkInput.value;
        const fill = $('pwd-strength-fill');
        const label = $('pwd-strength-label');
        const hintsEl = $('pwd-strength-hints');
        clearEl(hintsEl);

        if(!pwd){
          fill.style.width = '0%';
          fill.className = 'meter-fill';
          label.textContent = 'Type a password above to see its strength';
          return;
        }

        const { bits, bucket, hints } = scorePassword(pwd);
        fill.className = 'meter-fill m' + bucket;
        fill.style.width = (bucket * 20) + '%';
        label.textContent = `${BUCKET_LABELS[bucket]} — ~${bits} bits of estimated entropy`;

        hints.slice(0, 4).forEach(h => {
          const li = document.createElement('li');
          li.textContent = h;
          hintsEl.appendChild(li);
        });
      });
    }

    const toggleBtn = $('btn-toggle-pwd-visibility');
    if(toggleBtn && checkInput){
      toggleBtn.addEventListener('click', () => {
        const showing = checkInput.type === 'text';
        checkInput.type = showing ? 'password' : 'text';
        toggleBtn.textContent = showing ? 'Show' : 'Hide';
      });
    }
  })();

  /* ============================================================
     Security Headers Analyzer
     ============================================================ */
  (function(){
    const SECURITY_HEADERS = [
      ['content-security-policy', 'Content-Security-Policy'],
      ['strict-transport-security', 'Strict-Transport-Security'],
      ['x-frame-options', 'X-Frame-Options'],
      ['x-content-type-options', 'X-Content-Type-Options'],
      ['referrer-policy', 'Referrer-Policy'],
      ['permissions-policy', 'Permissions-Policy'],
      ['x-xss-protection', 'X-XSS-Protection']
    ];

    function normalizeUrl(raw){
      let url = raw.trim();
      if(!url) return null;
      if(!/^https?:\/\//i.test(url)) url = 'https://' + url;
      try{ return new URL(url).toString(); }catch(e){ return null; }
    }

    const btn = $('btn-analyze-headers');
    if(!btn) return;
    btn.addEventListener('click', async () => {
      const input = $('headers-url');
      const status = $('headers-status');
      const results = $('headers-results');
      clearEl(results);
      const url = normalizeUrl(input.value);
      if(!url){ status.textContent = 'Enter a valid URL first.'; return; }

      status.textContent = `Fetching ${url}…`;
      btn.disabled = true;

      let res;
      try{
        res = await fetchWithTimeout(url, { method: 'GET', mode: 'cors', cache: 'no-store', redirect: 'follow' }, 12000);
      }catch(e){
        status.textContent = '';
        const box = document.createElement('div');
        box.className = 'note-banner';
        box.innerHTML = '<strong>Could not read this URL from your browser.</strong> Most likely the target doesn\'t send an <code>Access-Control-Allow-Origin</code> header allowing cross-origin requests (the majority of ordinary websites don\'t, for pages that aren\'t APIs) — or the request timed out, or the URL is unreachable. This is a browser security boundary, not a bug in this tool.';
        results.appendChild(box);
        btn.disabled = false;
        return;
      }

      status.textContent = `Response received (HTTP ${res.status}). Reading exposed headers…`;

      const contentType = res.headers.get('content-type');
      if(contentType){
        addKV(results, 'Content-Type (readable by default)', contentType);
      }

      let anyExposed = false;
      SECURITY_HEADERS.forEach(([key, label]) => {
        const value = res.headers.get(key);
        const row = document.createElement('div');
        row.className = 'header-row ' + (value ? 'present' : 'unreadable');
        const hk = document.createElement('span');
        hk.className = 'hk';
        hk.textContent = label;
        const hv = document.createElement('span');
        hv.className = 'hv';
        hv.textContent = value || 'Not readable from this origin';
        if(value) anyExposed = true;
        row.appendChild(hk);
        row.appendChild(hv);
        results.appendChild(row);
      });

      const note = document.createElement('div');
      note.className = 'note-banner';
      note.style.marginTop = '14px';
      note.innerHTML = anyExposed
        ? '<strong>Note:</strong> headers shown as "Not readable from this origin" may still be present on the server — browsers only expose response headers a site explicitly lists via <code>Access-Control-Expose-Headers</code>, and almost none list every header shown above.'
        : '<strong>The fetch succeeded, but none of these headers were readable.</strong> That\'s the expected outcome for the large majority of sites: even when a server allows the cross-origin request itself, it also has to separately opt in via <code>Access-Control-Expose-Headers</code> before your browser will hand these specific values to page JavaScript — most servers never do. This isn\'t evidence the headers are missing, only that this browser-based method can\'t see them. For a reliable read, use your browser\'s DevTools → Network tab on the site directly.';
      results.appendChild(note);

      status.textContent = '';
      btn.disabled = false;
    });
  })();

  /* ============================================================
     Domain / IP Lookup
     ============================================================ */
  (function(){
    const btn = $('btn-lookup');
    if(!btn) return;
    btn.addEventListener('click', async () => {
      const input = $('lookup-query');
      const status = $('lookup-status');
      const results = $('lookup-results');
      clearEl(results);
      const query = input.value.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
      if(!query){ status.textContent = 'Enter a domain or IP address first.'; return; }

      status.textContent = `Looking up ${query}…`;
      btn.disabled = true;

      try{
        const res = await fetchWithTimeout(`https://ipwho.is/${encodeURIComponent(query)}`, {}, 10000);
        const data = await res.json();
        if(!data || data.success === false){
          status.textContent = '';
          addKV(results, 'Error', (data && data.message) || 'Lookup failed');
          btn.disabled = false;
          return;
        }

        status.textContent = '';
        addKV(results, 'IP address', data.ip);
        addKV(results, 'Type', data.type);
        addKV(results, 'City', data.city);
        addKV(results, 'Region', data.region);
        addKV(results, 'Country', data.country);
        addKV(results, 'Postal code', data.postal);
        addKV(results, 'Coordinates', (data.latitude && data.longitude) ? `${data.latitude}, ${data.longitude}` : null);
        addKV(results, 'Timezone', data.timezone && data.timezone.id);
        addKV(results, 'Currency', data.currency && data.currency.name);
        addKV(results, 'ISP', data.connection && data.connection.isp);
        addKV(results, 'Organization', data.connection && data.connection.org);
        addKV(results, 'ASN', data.connection && data.connection.asn);
        addKV(results, 'Domain (of ASN owner)', data.connection && data.connection.domain);
        if(data.security){
          addKV(results, 'VPN / Proxy / Tor', [data.security.vpn && 'VPN', data.security.proxy && 'Proxy', data.security.tor && 'Tor'].filter(Boolean).join(', ') || 'None detected');
          addKV(results, 'Hosting / Datacenter', data.security.hosting ? 'Yes' : 'No');
        }
      }catch(e){
        status.textContent = '';
        addKV(results, 'Error', 'Lookup failed or timed out.');
      }
      btn.disabled = false;
    });
  })();

  /* ============================================================
     DNS-over-HTTPS Resolver Check
     ============================================================ */
  (function(){
    const btn = $('btn-doh');
    if(!btn) return;

    async function queryCloudflare(host){
      const res = await fetchWithTimeout(
        `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`,
        { headers: { 'Accept': 'application/dns-json' } },
        8000
      );
      return res.json();
    }

    async function queryGoogle(host){
      const res = await fetchWithTimeout(
        `https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`,
        {},
        8000
      );
      return res.json();
    }

    function summarize(data){
      if(!data) return 'No response';
      if(data.Status !== 0) return `Resolver returned status ${data.Status} (non-success — e.g. NXDOMAIN)`;
      const answers = (data.Answer || []).filter(a => a.type === 1).map(a => a.data);
      return answers.length ? answers.join(', ') : 'No A records in the answer';
    }

    btn.addEventListener('click', async () => {
      const input = $('doh-host');
      const status = $('doh-status');
      const results = $('doh-results');
      clearEl(results);
      const host = input.value.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
      if(!host){ status.textContent = 'Enter a hostname first.'; return; }

      status.textContent = `Querying resolvers for ${host}…`;
      btn.disabled = true;

      const [cf, gg] = await Promise.allSettled([queryCloudflare(host), queryGoogle(host)]);
      status.textContent = '';

      addKV(results, 'Cloudflare (1.1.1.1) resolves to', cf.status === 'fulfilled' ? summarize(cf.value) : 'Request failed');
      addKV(results, 'Google (8.8.8.8) resolves to', gg.status === 'fulfilled' ? summarize(gg.value) : 'Request failed');

      if(cf.status === 'fulfilled' && gg.status === 'fulfilled'){
        const a = summarize(cf.value), b = summarize(gg.value);
        addKV(results, 'Resolvers agree?', a === b ? 'Yes' : 'No — often normal CDN/anycast routing, not necessarily a problem');
      }

      btn.disabled = false;
    });
  })();

  /* ============================================================
     Local Network Service Scanner
     ============================================================ */
  (function(){
    const startBtn = $('btn-scan-start');
    const stopBtn = $('btn-scan-stop');
    if(!startBtn) return;

    let stopRequested = false;
    let activeControllers = [];

    async function asyncPool(items, worker, concurrency){
      let idx = 0;
      const runners = new Array(Math.min(concurrency, items.length)).fill(0).map(async () => {
        while(idx < items.length){
          if(stopRequested) return;
          const i = idx++;
          await worker(items[i], i, items.length);
        }
      });
      await Promise.all(runners);
    }

    async function probeHost(ip, ports){
      for(const port of ports){
        if(stopRequested) return null;
        const controller = new AbortController();
        activeControllers.push(controller);
        const timer = setTimeout(() => controller.abort(), 700);
        try{
          // no-cors: we can't read the response, only whether the request settled instead of
          // erroring — a resolved promise is a real (if unreadable) signal that something
          // answered on that port. See the mixed-content note above: on this HTTPS page,
          // every one of these will typically reject immediately by design.
          await fetch(`http://${ip}:${port}/`, { mode: 'no-cors', cache: 'no-store', signal: controller.signal });
          clearTimeout(timer);
          return port;
        }catch(e){
          clearTimeout(timer);
        }
      }
      return null;
    }

    startBtn.addEventListener('click', async () => {
      const subnet = $('scan-subnet').value.trim().replace(/\.$/, '');
      const start = Math.max(1, Math.min(254, parseInt($('scan-start').value, 10) || 1));
      const end = Math.max(start, Math.min(254, parseInt($('scan-end').value, 10) || start));
      const ports = $('scan-ports').value.split(',').map(p => parseInt(p.trim(), 10)).filter(p => p > 0 && p < 65536).slice(0, 8);

      if(!/^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(subnet)){
        $('scan-progress').textContent = 'Subnet must look like "192.168.1" (first three octets only).';
        return;
      }
      if(!ports.length){
        $('scan-progress').textContent = 'Enter at least one valid port.';
        return;
      }
      const hostCount = end - start + 1;
      if(hostCount * ports.length > 1200){
        $('scan-progress').textContent = `That's ${hostCount} hosts × ${ports.length} ports — too many for one run. Narrow the range (try 50 hosts or fewer).`;
        return;
      }

      stopRequested = false;
      activeControllers = [];
      startBtn.disabled = true;
      stopBtn.disabled = false;
      const resultsEl = $('scan-results');
      clearEl(resultsEl);
      $('scan-pill').textContent = 'scanning';

      const hosts = [];
      for(let i = start; i <= end; i++) hosts.push(`${subnet}.${i}`);

      const startedAt = Date.now();
      let scanned = 0;
      let responded = 0;

      await asyncPool(hosts, async (ip, _idx, total) => {
        const port = await probeHost(ip, ports);
        scanned++;
        $('scan-progress').textContent = `Scanning host ${scanned}/${total} (${ip})…`;
        if(port){
          responded++;
          const row = document.createElement('div');
          row.className = 'scan-host-row';
          const k = document.createElement('span');
          k.textContent = ip;
          const v = document.createElement('span');
          v.className = 'responded';
          v.textContent = `responded on port ${port}`;
          row.appendChild(k);
          row.appendChild(v);
          resultsEl.appendChild(row);
        }
      }, 16);

      const elapsedSec = (Date.now() - startedAt) / 1000;
      const elapsed = elapsedSec.toFixed(1);
      const stoppedEarly = stopRequested;
      let summary = stoppedEarly
        ? `Stopped after ${scanned}/${hosts.length} hosts (${elapsed}s) — ${responded} responded.`
        : `Scanned ${hosts.length} hosts × ${ports.length} ports in ${elapsed}s — ${responded} responded.`;
      if(!stoppedEarly && responded === 0 && location.protocol === 'https:' && elapsedSec < hosts.length * 0.15){
        summary += ' Every request failed near-instantly, consistent with mixed-content blocking on this HTTPS page rather than an actual empty network — see the note above.';
      }
      $('scan-progress').textContent = summary;
      $('scan-pill').textContent = stoppedEarly ? 'stopped' : 'done';

      startBtn.disabled = false;
      stopBtn.disabled = true;
    });

    stopBtn.addEventListener('click', () => {
      stopRequested = true;
      activeControllers.forEach(c => { try{ c.abort(); }catch(e){} });
      stopBtn.disabled = true;
    });
  })();

})();
