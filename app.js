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
  function checkWebRTC(){
    return new Promise((resolve) => {
      const found = [];
      let pc;
      try{
        pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] });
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
      setTimeout(finish, 2500);
    });
  }

  checkWebRTC().then(result => {
    const rows = $('webrtc-rows');
    rows.textContent = '';
    const pill = $('webrtc-pill');

    if(!result.supported){
      addRow(rows, 'Scan status', 'WebRTC not supported in this browser');
      pill.textContent = 'n/a';
      return;
    }

    const unique = [];
    const seen = new Set();
    result.candidates.forEach(c => {
      const isMdns = c.ip.endsWith('.local');
      const key = c.ip + c.type;
      if(seen.has(key)) return;
      seen.add(key);
      unique.push(Object.assign({}, c, { isMdns }));
    });

    if(unique.length === 0){
      addRow(rows, 'Result', 'No IP addresses exposed via WebRTC');
      pill.textContent = 'clean';
      pill.classList.add('safe');
      ledOn('led-webrtc', false);
      return;
    }

    let anyRawLocal = false;
    unique.forEach((c) => {
      const label = c.isMdns ? 'Local IP (masked by browser)' : (c.type === 'host' ? 'Local network IP' : `Public IP (via ${c.type})`);
      if(c.type === 'host' && !c.isMdns) anyRawLocal = true;
      addRow(rows, label, c.isMdns ? 'hidden (mDNS)' : c.ip);
    });

    pill.textContent = anyRawLocal ? 'exposed' : 'partial';
    pill.classList.add(anyRawLocal ? 'flag' : 'safe');
    ledOn('led-webrtc', anyRawLocal);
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
    const facts = [
      ['IP address', $('ip-value') && $('ip-value').textContent],
      ['Location', $('ip-loc') && $('ip-loc').textContent],
      ['VPN / Proxy', $('net-vpn') && $('net-vpn').textContent],
      ['WebRTC exposure', $('webrtc-pill') && $('webrtc-pill').textContent]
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
