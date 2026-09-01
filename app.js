(function(){

  const $ = (id) => document.getElementById(id);
  function setText(id, val, fallback){ const el = $(id); if(!el) return; el.textContent = (val === undefined || val === null || val === '') ? (fallback || '—') : val; el.classList.remove('skeleton'); }

  function ledOn(id, on){
    const el = $(id);
    if(!el) return;
    el.classList.remove('on','warn');
    el.classList.add(on ? 'warn' : 'on');
  }

  // Three-state variant (safe / flag / maybe) used where a heuristic guess needs to look
  // visually distinct from a provider-confirmed result — see looksLikeHosting() below.
  function ledState(id, state){
    const el = $(id);
    if(!el) return;
    el.classList.remove('on','warn','maybe');
    if(state === 'flag') el.classList.add('warn');
    else if(state === 'maybe') el.classList.add('maybe');
    else if(state === 'safe') el.classList.add('on');
  }

  // ---------------- Hosting/VPN heuristic (best-effort, secondary signal) ----------------
  // Free VPN-detection databases only recognize IP ranges belonging to known commercial VPN
  // services. A self-hosted VPN (a personal OpenVPN/Pritunl/WireGuard server rented from a small
  // hosting or CDN provider) has no such entry, so the provider correctly reports "no data" rather
  // than a false "not a VPN." When that happens, fall back to checking the ISP/org/domain name for
  // hosting/datacenter/CDN language — it can't confirm VPN use, but it's a real, honestly-labeled
  // clue: that kind of infrastructure is exactly where both public and private VPN exit points live.
  const HOSTING_HINT = /hosting|hosted|data ?cent(?:er|re)|\bcolo(?:cation)?\b|dedicated server|\bvps\b|cdn|\bcloud\b|digitalocean|\blinode\b|\bvultr\b|\bovh\b|hetzner|leaseweb|\bscaleway\b|contabo|\bakamai\b|cloudflare|fastly/i;
  function looksLikeHosting(){
    const text = Array.prototype.slice.call(arguments).filter(Boolean).join(' ');
    return text ? HOSTING_HINT.test(text) : false;
  }

  function addRow(container, key, value){
    const row = document.createElement('div');
    row.className = 'row';
    const k = document.createElement('span');
    k.className = 'k';
    k.textContent = key;
    const v = document.createElement('span');
    v.className = 'v';
    v.textContent = value;
    row.appendChild(k);
    row.appendChild(v);
    container.appendChild(row);
    return row;
  }

  function fetchWithTimeout(url, opts, ms){
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), ms);
    return fetch(url, Object.assign({}, opts, { signal: controller.signal })).finally(() => clearTimeout(timer));
  }

  // ---------------- Privacy Score ----------------
  // Combines signals already computed on this page into one 0-100 number. This is NOT a
  // measure of "are you using a VPN" — it's a measure of how much passive tracking surface
  // this specific browser session is leaving open right now: does WebRTC leak a real IP behind
  // whatever's protecting your connection, is anything blocking trackers, and are you sending
  // the two opt-in "please don't track me" signals browsers support. Weights are documented
  // inline so the number is explainable, not a black box.
  const SCORE_WEIGHTS = { webrtc: 35, adblock: 20, gpc: 15, dnt: 10, anon: 20 };
  const scoreState = { webrtc: null, adblock: null, gpc: null, dnt: null, anon: null };

  function scoreRowText(label, ok, note){
    return { label, ok, note };
  }

  function computeScore(){
    let total = 0;
    const rows = [];

    if(scoreState.webrtc === 'clean'){ total += SCORE_WEIGHTS.webrtc; rows.push(scoreRowText('WebRTC leak-free', true, 'No raw IP exposed')); }
    else if(scoreState.webrtc === 'partial'){ total += SCORE_WEIGHTS.webrtc * 0.4; rows.push(scoreRowText('WebRTC leak-free', 'partial', 'Local network IP visible, no public leak')); }
    else if(scoreState.webrtc === 'exposed'){ rows.push(scoreRowText('WebRTC leak-free', false, 'Raw IP exposed via WebRTC')); }
    else { rows.push(scoreRowText('WebRTC leak-free', 'unknown', 'Still checking…')); }

    if(scoreState.adblock === true){ total += SCORE_WEIGHTS.adblock; rows.push(scoreRowText('Ad / tracker blocker active', true, 'Detected (best-effort)')); }
    else if(scoreState.adblock === false){ rows.push(scoreRowText('Ad / tracker blocker active', false, 'Not detected')); }
    else { rows.push(scoreRowText('Ad / tracker blocker active', 'unknown', 'Still checking…')); }

    if(scoreState.gpc === true){ total += SCORE_WEIGHTS.gpc; rows.push(scoreRowText('Global Privacy Control sent', true, 'Sent')); }
    else { rows.push(scoreRowText('Global Privacy Control sent', false, 'Not sent')); }

    if(scoreState.dnt === true){ total += SCORE_WEIGHTS.dnt; rows.push(scoreRowText('Do Not Track sent', true, 'Sent (largely ignored by sites)')); }
    else { rows.push(scoreRowText('Do Not Track sent', false, 'Not sent')); }

    if(scoreState.anon === 'yes'){ total += SCORE_WEIGHTS.anon; rows.push(scoreRowText('IP anonymized (VPN / hosting)', true, 'Confirmed by provider')); }
    else if(scoreState.anon === 'maybe'){ total += SCORE_WEIGHTS.anon * 0.5; rows.push(scoreRowText('IP anonymized (VPN / hosting)', 'partial', 'Heuristic match, not confirmed')); }
    else if(scoreState.anon === 'no'){ rows.push(scoreRowText('IP anonymized (VPN / hosting)', false, 'Not detected — this is normal for a home/mobile connection')); }
    else { rows.push(scoreRowText('IP anonymized (VPN / hosting)', 'unknown', 'Still checking…')); }

    return { total: Math.round(total), rows };
  }

  function renderScore(){
    const numEl = $('score-number');
    const fillEl = $('score-bar-fill');
    const pillEl = $('score-pill');
    const rowsEl = $('score-rows');
    if(!numEl || !fillEl || !rowsEl) return;

    const { total, rows } = computeScore();
    numEl.textContent = total;
    numEl.classList.remove('skeleton');
    fillEl.style.width = total + '%';

    let label, cls;
    if(total >= 80){ label = 'Strong'; cls = 'safe'; }
    else if(total >= 50){ label = 'Moderate'; cls = 'maybe'; }
    else { label = 'Exposed'; cls = 'flag'; }
    fillEl.classList.remove('score-safe', 'score-maybe', 'score-flag');
    fillEl.classList.add('score-' + cls);
    if(pillEl){
      pillEl.textContent = label;
      pillEl.classList.remove('safe', 'flag');
      if(cls === 'safe') pillEl.classList.add('safe');
      if(cls === 'flag') pillEl.classList.add('flag');
    }

    rowsEl.textContent = '';
    rows.forEach(r => {
      const row = document.createElement('div');
      row.className = 'row';
      const k = document.createElement('span');
      k.className = 'k';
      k.textContent = r.label;
      const v = document.createElement('span');
      v.className = 'v score-v';
      v.textContent = (r.ok === 'unknown' ? '…' : r.note);
      v.classList.add(r.ok === true ? 'score-good' : r.ok === false ? 'score-bad' : r.ok === 'partial' ? 'score-partial' : 'score-pending');
      row.appendChild(k);
      row.appendChild(v);
      rowsEl.appendChild(row);
    });
  }

  function updateScore(key, value){
    scoreState[key] = value;
    renderScore();
  }
  updateScore('webrtc', null); // paint initial pending state
  // Render once more after 9s no matter what's still pending, so a slow/failed API never
  // leaves the score panel stuck on skeleton text.
  setTimeout(renderScore, 9000);

  // ---------------- IP + Geolocation ----------------
  async function fetchIPInfo(){
    // Primary: ipwho.is (free, no key, CORS-enabled, includes security flags)
    try{
      const res = await fetch('https://ipwho.is/');
      const data = await res.json();
      if(data && data.success !== false){
        return {
          ip: data.ip,
          city: data.city, region: data.region, country: data.country, postal: data.postal,
          lat: data.latitude, lon: data.longitude,
          tz: data.timezone && data.timezone.id,
          isp: data.connection && data.connection.isp,
          org: data.connection && data.connection.org,
          asn: data.connection && data.connection.asn,
          domain: data.connection && data.connection.domain,
          vpn: data.security ? !!(data.security.vpn || data.security.proxy || data.security.tor) : null,
          hosting: data.security ? !!data.security.hosting : null
        };
      }
    }catch(e){ /* fall through to backup */ }

    // Fallback: ipapi.co (free tier, no key for light use)
    try{
      const res = await fetch('https://ipapi.co/json/');
      const data = await res.json();
      return {
        ip: data.ip,
        city: data.city, region: data.region, country: data.country_name, postal: data.postal,
        lat: data.latitude, lon: data.longitude,
        tz: data.timezone,
        isp: data.org, org: data.org, asn: data.asn,
        vpn: null, hosting: null
      };
    }catch(e){ /* fall through to last resort */ }

    // Last resort: IP address only
    try{
      const res = await fetch('https://api.ipify.org?format=json');
      const data = await res.json();
      return { ip: data.ip, vpn: null, hosting: null };
    }catch(e){
      return { ip: null, vpn: null, hosting: null };
    }
  }

  fetchIPInfo().then(info => {
    setText('ip-value', info.ip, 'unavailable');
    const copyIpBtn = $('btn-copy-ip');
    if(copyIpBtn && info.ip){
      copyIpBtn.disabled = false;
      copyIpBtn.addEventListener('click', async () => {
        try{
          await navigator.clipboard.writeText(info.ip);
          const original = copyIpBtn.textContent;
          copyIpBtn.textContent = 'Copied';
          setTimeout(() => { copyIpBtn.textContent = original; }, 1500);
        }catch(e){
          copyIpBtn.textContent = 'Select manually';
        }
      });
    }
    const locLine = [info.city, info.region, info.country].filter(Boolean).join(', ');
    setText('ip-loc', locLine, 'location unavailable');

    setText('loc-city', info.city);
    setText('loc-region', info.region);
    setText('loc-country', info.country);
    setText('loc-postal', info.postal);
    setText('loc-coords', (info.lat && info.lon) ? `${info.lat}, ${info.lon}` : null);
    setText('loc-tz', info.tz);

    setText('net-isp', info.isp);
    setText('net-org', info.org);
    setText('net-asn', info.asn);

    const hostingHint = looksLikeHosting(info.isp, info.org, info.domain);

    if(info.hosting === null){
      if(hostingHint){
        setText('net-hosting', 'Possibly — no verdict from the provider, but the ISP/org name suggests datacenter or CDN infrastructure (heuristic, not confirmed)');
        ledState('led-hosting', 'maybe');
      } else {
        setText('net-hosting', 'not available from this provider');
      }
    } else {
      setText('net-hosting', info.hosting ? 'Yes' : 'No');
      ledState('led-hosting', info.hosting ? 'flag' : 'safe');
    }

    if(info.vpn === null){
      if(hostingHint){
        setText('net-vpn', 'Unknown — the provider has no VPN classification for this IP, but it sits on datacenter/CDN infrastructure, which is where both commercial and self-hosted VPN servers typically run');
        ledState('led-vpn', 'maybe');
      } else {
        setText('net-vpn', 'not available from this provider');
      }
    } else {
      setText('net-vpn', info.vpn ? 'Yes' : 'No');
      ledState('led-vpn', info.vpn ? 'flag' : 'safe');
    }

    // Feed the Privacy Score: "anonymized" means either signal (VPN/proxy or hosting IP)
    // came back confirmed-yes; a heuristic hosting hint gets partial credit, not full.
    if(!info.ip){ updateScore('anon', null); }
    else if(info.hosting === true || info.vpn === true){ updateScore('anon', 'yes'); }
    else if(info.hosting === null && info.vpn === null){ updateScore('anon', hostingHint ? 'maybe' : 'no'); }
    else { updateScore('anon', 'no'); }

    // Location / clock consistency: does the IP-implied timezone match the system timezone?
    // A mismatch is a known tell for VPN use (or just a manually changed system clock) —
    // it's a real signal, but not proof of either on its own, so it's worded as a fact, not an accusation.
    try{
      const systemTz = Intl.DateTimeFormat().resolvedOptions().timeZone;
      if(info.tz && systemTz){
        const match = info.tz === systemTz;
        setText('priv-tzmatch', match ? `Match (${systemTz})` : `Mismatch — IP says ${info.tz}, device says ${systemTz}`);
      } else {
        setText('priv-tzmatch', 'unable to compare');
      }
    }catch(e){
      setText('priv-tzmatch', 'unable to compare');
    }
  });

  // ---------------- IPv6 reachability ----------------
  // api6.ipify.org only resolves over IPv6 — if it fails, this connection has no IPv6 route
  // (or something in between is blocking it). Best-effort, not a certified test.
  fetch('https://api6.ipify.org?format=json')
    .then(res => res.json())
    .then(data => setText('net-ipv6', (data && data.ip && data.ip.includes(':')) ? `Yes (${data.ip})` : 'No'))
    .catch(() => setText('net-ipv6', 'No'));

  // ---------------- Do Not Track / Global Privacy Control ----------------
  // Both are signals a browser sends, not enforced rules — most sites are free to ignore them.
  // DNT is largely deprecated (Safari dropped support for sending it); GPC is newer and
  // currently only sent by default in Firefox, Brave, and DuckDuckGo's browser.
  (function(){
    const dntRaw = navigator.doNotTrack || window.doNotTrack || (navigator.msDoNotTrack);
    const dntOn = dntRaw === '1' || dntRaw === 'yes';
    setText('priv-dnt', dntOn ? 'Sent (largely ignored by sites today)' : 'Not sent');
    setText('priv-gpc', navigator.globalPrivacyControl ? 'Sent' : 'Not sent (or unsupported by this browser)');
    updateScore('dnt', dntOn);
    updateScore('gpc', !!navigator.globalPrivacyControl);
  })();

  // ---------------- Ad / tracker blocker detection (best-effort) ----------------
  // Combines two techniques that never execute third-party code in the page: a bait element
  // styled like an ad slot (most blockers hide elements matching common ad-related class names),
  // and a no-cors network probe against a known ad-network URL (most blockers intercept the
  // request itself, at the network layer, before it ever reaches the page). Earlier versions of
  // this check loaded the real ad script via a <script> tag to test it — that meant, on any
  // browser without a blocker, third-party code from an ad network would actually run on a page
  // that promises not to load trackers. This version gets the same signal without ever letting
  // that code execute.
  function detectAdBlocker(){
    const bait = document.createElement('div');
    bait.className = 'adsbox ad-banner adsbygoogle advertisement ad-placement';
    bait.style.cssText = 'position:absolute; top:-9999px; left:-9999px; width:120px; height:30px;';
    document.body.appendChild(bait);

    const baitCheck = new Promise((resolve) => {
      setTimeout(() => {
        const blocked = bait.offsetHeight === 0 || bait.offsetParent === null || getComputedStyle(bait).display === 'none';
        bait.remove();
        resolve(blocked);
      }, 400);
    });

    const networkCheck = fetchWithTimeout(
      'https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js',
      { mode: 'no-cors', cache: 'no-store' },
      1500
    ).then(() => false).catch(() => true);

    return Promise.all([baitCheck, networkCheck]).then(([baitBlocked, networkBlocked]) => baitBlocked || networkBlocked);
  }
  detectAdBlocker().then(blocked => {
    setText('priv-adblock', blocked ? 'Detected (best-effort check)' : 'Not detected (best-effort check)');
    updateScore('adblock', blocked);
  });

  // ---------------- Canvas fingerprint (illustrative) ----------------
  function getCanvasFingerprint(){
    try{
      const canvas = document.createElement('canvas');
      canvas.width = 240; canvas.height = 60;
      const ctx = canvas.getContext('2d');
      ctx.textBaseline = 'top';
      ctx.font = "16px Arial";
      ctx.fillStyle = '#f2a93b';
      ctx.fillRect(0, 0, 240, 60);
      ctx.fillStyle = '#10151c';
      ctx.fillText('Glasshouse fingerprint', 4, 20);
      ctx.strokeStyle = '#4fd1c5';
      ctx.beginPath();
      ctx.arc(50, 40, 15, 0, Math.PI * 2);
      ctx.stroke();
      const dataUrl = canvas.toDataURL();
      let hash = 0;
      for(let i = 0; i < dataUrl.length; i++){
        hash = ((hash << 5) - hash + dataUrl.charCodeAt(i)) | 0;
      }
      return Math.abs(hash).toString(16);
    }catch(e){
      return null;
    }
  }
  setText('priv-canvas', getCanvasFingerprint(), 'unavailable in this browser');

  // ---------------- Precise GPS (on demand) ----------------
  $('btn-gps').addEventListener('click', function(){
    const btn = this;
    if(!navigator.geolocation){
      btn.textContent = 'Geolocation not supported by this browser';
      btn.disabled = true;
      return;
    }
    btn.textContent = 'Requesting permission…';
    navigator.geolocation.getCurrentPosition(async (pos) => {
      $('gps-rows').classList.remove('gps-rows-hidden');
      const { latitude, longitude, accuracy } = pos.coords;
      setText('gps-coords', `${latitude.toFixed(6)}, ${longitude.toFixed(6)}`);
      setText('gps-acc', `± ${Math.round(accuracy)} meters`);
      btn.textContent = 'Precise location revealed';
      btn.disabled = true;

      try{
        const res = await fetch(`https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat=${latitude}&lon=${longitude}`);
        const data = await res.json();
        setText('gps-addr', data.display_name, 'address lookup unavailable');
      }catch(e){
        setText('gps-addr', 'address lookup unavailable');
      }
    }, (err) => {
      btn.textContent = 'Permission denied';
      btn.disabled = true;
      setText('gps-coords', 'permission denied');
    });
  });

  // ---------------- Device / browser fingerprint ----------------
  setText('dev-ua', navigator.userAgent);
  setText('dev-platform', navigator.platform);
  setText('dev-screen', `${screen.width} × ${screen.height}px (window ${window.innerWidth} × ${window.innerHeight})`);
  setText('dev-color', `${screen.colorDepth}-bit`);
  setText('dev-lang', (navigator.languages || [navigator.language]).join(', '));

  // Network Information API (Chromium-only)
  const conn = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
  if(conn){
    setText('net-conn', conn.effectiveType || 'unknown');
    setText('net-speed', conn.downlink ? `~${conn.downlink} Mbps (${conn.rtt || '?'}ms RTT)` : 'unavailable');
  } else {
    setText('net-conn', 'not exposed by this browser');
    setText('net-speed', 'not exposed by this browser');
  }

  // ---------------- WebRTC leak check ----------------
  // Queries several independent public STUN servers in one gathering pass, not just one —
  // some networks/firewalls block or rate-limit an individual STUN provider, which can hide
  // a real leak behind a false "clean" result. Asking three raises the odds of finding every
  // address your browser is actually willing to hand out.
  const STUN_SERVERS = [
    'stun:stun.l.google.com:19302',
    'stun:stun1.l.google.com:19302',
    'stun:stun.cloudflare.com:3478'
  ];
  function checkWebRTC(){
    return new Promise((resolve) => {
      const found = [];
      let pc;
      try{
        pc = new RTCPeerConnection({ iceServers: STUN_SERVERS.map(urls => ({ urls })) });
      }catch(e){ resolve({ supported: false, candidates: [] }); return; }

      pc.createDataChannel('probe');
      pc.onicecandidate = (e) => {
        if(!e.candidate){ finish(); return; }
        const c = e.candidate.candidate;
        const ipMatch = c.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/) || c.match(/([0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}/);
        const typeMatch = c.match(/typ (\w+)/);
        if(ipMatch){
          found.push({ ip: ipMatch[0], type: typeMatch ? typeMatch[1] : 'unknown' });
        }
      };
      pc.createOffer().then(o => pc.setLocalDescription(o)).catch(() => finish());

      let done = false;
      function finish(){
        if(done) return;
        done = true;
        try{ pc.close(); }catch(e){}
        resolve({ supported: true, candidates: found });
      }
      // Slightly longer than before (3.5s) since gathering against three servers takes a bit
      // more time than one, especially on a slower connection.
      setTimeout(finish, 3500);
    });
  }

  checkWebRTC().then(result => {
    const rows = $('webrtc-rows');
    rows.textContent = '';
    const pill = $('webrtc-pill');

    if(!result.supported){
      addRow(rows, 'Scan status', 'WebRTC not supported in this browser');
      pill.textContent = 'n/a';
      updateScore('webrtc', 'clean'); // nothing to leak if the API doesn't exist
      return;
    }

    const unique = [];
    const seen = new Set();
    result.candidates.forEach(c => {
      const isMdns = c.ip.endsWith('.local');
      const isIPv6 = c.ip.includes(':');
      const key = c.ip + c.type;
      if(seen.has(key)) return;
      seen.add(key);
      unique.push(Object.assign({}, c, { isMdns, isIPv6 }));
    });

    if(unique.length === 0){
      addRow(rows, 'Result', 'No IP addresses exposed via WebRTC');
      pill.textContent = 'clean';
      pill.classList.add('safe');
      ledOn('led-webrtc', false);
      updateScore('webrtc', 'clean');
      return;
    }

    const localRaw = unique.filter(c => c.type === 'host' && !c.isMdns);
    const localMasked = unique.filter(c => c.isMdns);
    const publicAddrs = unique.filter(c => (c.type === 'srflx' || c.type === 'prflx') && !c.isMdns);
    const relayAddrs = unique.filter(c => c.type === 'relay');

    const summary = `${unique.length} unique address${unique.length === 1 ? '' : 'es'} found — ` +
      `${publicAddrs.length} public, ${localRaw.length} local (exposed), ${localMasked.length} local (masked)` +
      (relayAddrs.length ? `, ${relayAddrs.length} relay` : '');
    addRow(rows, 'Summary', summary);

    publicAddrs.forEach(c => addRow(rows, `Public IP${c.isIPv6 ? ' (IPv6)' : ''} — via ${c.type}`, c.ip));
    localRaw.forEach(c => addRow(rows, `Local network IP${c.isIPv6 ? ' (IPv6)' : ''} — exposed`, c.ip));
    localMasked.forEach(() => addRow(rows, 'Local network IP — masked by browser', 'hidden (mDNS .local)'));
    relayAddrs.forEach(c => addRow(rows, 'Relay (TURN) address', c.ip));

    const anyRawLocal = localRaw.length > 0;
    pill.textContent = anyRawLocal ? 'exposed' : 'partial';
    pill.classList.add(anyRawLocal ? 'flag' : 'safe');
    ledOn('led-webrtc', anyRawLocal);
    // Score-wise: a raw local IP is still a real leak (it confirms your private subnet to any
    // site, useful for network-targeted attacks), but only a raw public IP defeats a VPN's
    // whole purpose — so local-only exposure gets partial credit, not zero.
    updateScore('webrtc', anyRawLocal ? 'exposed' : (publicAddrs.length ? 'partial' : 'clean'));
  });

  // ---------------- Save report as PDF ----------------
  // Uses the browser's native print-to-PDF rather than a bundled PDF library, so the
  // report always reflects exactly what's on screen and no third-party script is needed.
  function stampPrintMeta(){
    const ts = $('print-timestamp');
    if(ts) ts.textContent = `Generated ${new Date().toLocaleString()}`;

    const qf = $('print-quickfacts');
    if(!qf) return;
    qf.textContent = '';
    const scoreNum = $('score-number');
    const scoreText = (scoreNum && scoreNum.textContent && scoreNum.textContent !== '—') ? `${scoreNum.textContent} / 100` : null;
    const facts = [
      ['IP address', $('ip-value') && $('ip-value').textContent],
      ['Location', $('ip-loc') && $('ip-loc').textContent],
      ['VPN / Proxy', $('net-vpn') && $('net-vpn').textContent],
      ['WebRTC exposure', $('webrtc-pill') && $('webrtc-pill').textContent],
      ['Privacy Score', scoreText]
    ];
    facts.forEach(([label, value]) => {
      if(!value) return;
      const wrap = document.createElement('div');
      wrap.className = 'qf';
      const k = document.createElement('div');
      k.className = 'qf-k';
      k.textContent = label;
      const v = document.createElement('div');
      v.className = 'qf-v';
      v.textContent = value;
      wrap.appendChild(k);
      wrap.appendChild(v);
      qf.appendChild(wrap);
    });
  }
  window.addEventListener('beforeprint', stampPrintMeta);
  const pdfBtn = $('btn-pdf');
  if(pdfBtn){
    pdfBtn.addEventListener('click', () => {
      stampPrintMeta();
      window.print();
    });
  }

})();
