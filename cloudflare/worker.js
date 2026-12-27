// ZyloView signaling server — Cloudflare Workers + Durable Object edition.
// Same protocol as server/src/index.ts (Node version).
// Consent model: a 6-digit code only lets a viewer REQUEST access. The host must
// send APPROVE_REQUEST before the server pairs the peers and relays OFFER/ANSWER/ICE.
// The server never receives video/screen data and never logs SDP bodies.

const SESSION_EXPIRATION_MS = 600 * 1000; // 10 minutes, same as SESSION_EXPIRATION=600

function clean(s, max = 80) {
  return typeof s === 'string' ? s.replace(/[<>]/g, '').slice(0, max) : '';
}
function b64url(bytes) {
  let bin = '';
  for (const b of new Uint8Array(bytes)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
async function hmac(secret, data, hash = 'SHA-256') {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret), { name: 'HMAC', hash }, false, ['sign']);
  return crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
}
async function issueToken(secret, name) {
  const payload = b64url(new TextEncoder().encode(JSON.stringify({ name, iat: Date.now() })));
  const sig = b64url(await hmac(secret, payload));
  return `${payload}.${sig}`;
}
async function verifyToken(secret, token) {
  const [payload, sig] = token.split('.');
  if (!payload || !sig) return false;
  const expected = b64url(await hmac(secret, payload));
  if (sig.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < sig.length; i++) diff |= sig.charCodeAt(i) ^ expected.charCodeAt(i);
  return diff === 0;
}

export class SignalingServer {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.clients = new Map();   // clientId -> client
    this.sessions = new Map();  // sessionId -> session
    this.codeIndex = new Map(); // code -> sessionId
    this.rate = new Map();      // ip -> timestamps[]
  }

  authSecret() { return this.env.AUTH_SECRET || 'dev-only-change-me'; }

  async iceServers() {
    const stun = this.env.STUN_URL || 'stun:stun.l.google.com:19302';
    const list = [{ urls: [stun] }];
    // Cloudflare Realtime TURN: mint short-lived credentials via API.
    if (this.env.CF_TURN_KEY_ID && this.env.CF_TURN_API_TOKEN) {
      try {
        const r = await fetch(
          `https://rtc.live.cloudflare.com/v1/turn/keys/${this.env.CF_TURN_KEY_ID}/credentials/generate-ice-servers`,
          { method: 'POST',
            headers: { 'Authorization': `Bearer ${this.env.CF_TURN_API_TOKEN}`,
                       'Content-Type': 'application/json' },
            body: JSON.stringify({ ttl: 86400 }) });
        if (r.ok) {
          const data = await r.json();
          if (Array.isArray(data.iceServers)) return data.iceServers;
        }
      } catch (e) { /* fall through to STUN/static TURN */ }
    }
    // Metered Open Relay TURN: fetch iceServers with the account API key.
    if (this.env.METERED_APP && this.env.METERED_API_KEY) {
      try {
        const r = await fetch(
          `https://${this.env.METERED_APP}.metered.live/api/v1/turn/credentials?apiKey=${encodeURIComponent(this.env.METERED_API_KEY)}`);
        if (r.ok) {
          const data = await r.json();
          if (Array.isArray(data) && data.length) return data;
          if (Array.isArray(data.iceServers)) return data.iceServers;
        }
      } catch (e) { /* fall through */ }
    }
    // Static TURN credentials (e.g. Metered).
    if (this.env.TURN_URL && this.env.TURN_USERNAME && this.env.TURN_CREDENTIAL) {
      list.push({ urls: this.env.TURN_URL.split(',').map(s => s.trim()),
                  username: this.env.TURN_USERNAME, credential: this.env.TURN_CREDENTIAL });
      return list;
    }
    if (this.env.TURN_URL && this.env.TURN_SECRET) {
      const expiry = Math.floor(Date.now() / 1000) + 3600;
      const username = `${expiry}:zyloview`;
      const credential = btoa(String.fromCharCode(
        ...new Uint8Array(await hmac(this.env.TURN_SECRET, username, 'SHA-1'))));
      list.push({ urls: this.env.TURN_URL.split(',').map(s => s.trim()), username, credential });
    }
    return list;
  }

  send(client, obj) {
    if (client && client.ws.readyState === WebSocket.OPEN) {
      try { client.ws.send(JSON.stringify(obj)); } catch (e) { /* socket gone */ }
    }
  }
  error(client, message) { if (client) this.send(client, { type: 'ERROR', message }); }

  rateLimited(ip) {
    const now = Date.now();
    const arr = (this.rate.get(ip) || []).filter(t => now - t < 60_000);
    arr.push(now);
    this.rate.set(ip, arr);
    return arr.length > 60;
  }

  newCode() {
    for (let i = 0; i < 50; i++) {
      const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1_000_000).padStart(6, '0');
      if (!this.codeIndex.has(code)) return code;
    }
    throw new Error('code_space_full');
  }

  endSession(session, notify) {
    this.sessions.delete(session.id);
    this.codeIndex.delete(session.code);
    for (const id of [session.hostId, session.viewerId]) {
      const c = id ? this.clients.get(id) : undefined;
      if (c) {
        if (notify) this.send(c, { type: 'SESSION_END', sessionId: session.id });
        c.sessionId = undefined;
      }
    }
  }

  sweep() {
    const now = Date.now();
    for (const s of [...this.sessions.values()]) {
      if (s.status !== 'active' && now > s.expiresAt) this.endSession(s, true);
    }
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === '/health') {
      return new Response('{"ok":true,"service":"zyloview-signaling"}',
        { headers: { 'Content-Type': 'application/json' } });
    }
    if (url.pathname !== '/ws' || request.headers.get('Upgrade') !== 'websocket') {
      return new Response('Not found', { status: 404 });
    }
    const pair = new WebSocketPair();
    const [clientWs, serverWs] = Object.values(pair);
    serverWs.accept();

    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    const client = {
      ws: serverWs, id: crypto.randomUUID(), name: 'Guest', device: '',
      authed: false, sessionId: undefined, actionCount: 0,
    };
    this.clients.set(client.id, client);
    this.sweep();

    serverWs.addEventListener('message', async (event) => {
      let msg;
      try { msg = JSON.parse(event.data); } catch { this.error(client, 'bad_json'); return; }
      const type = clean(msg.type, 32);

      if (type === 'PING') { this.send(client, { type: 'PONG' }); return; }
      if (type === 'AUTH') {
        client.name = clean(msg.name) || 'Guest';
        client.device = clean(msg.device);
        const token = clean(msg.token, 512);
        client.authed = token ? await verifyToken(this.authSecret(), token) : true;
        this.send(client, { type: 'AUTH_OK', token: await issueToken(this.authSecret(), client.name) });
        return;
      }
      if (!client.authed) { this.error(client, 'not_authenticated'); return; }
      if (type === 'CREATE_SESSION' || type === 'JOIN_SESSION') {
        if (this.rateLimited(ip) || ++client.actionCount > 20) {
          this.error(client, 'rate_limited'); return;
        }
      }

      switch (type) {
        case 'CREATE_SESSION': {
          const session = {
            id: crypto.randomUUID(), code: this.newCode(), hostId: client.id,
            viewerId: undefined, status: 'waiting',
            quality: clean(msg.quality, 16) || 'MEDIUM',
            createdAt: Date.now(), expiresAt: Date.now() + SESSION_EXPIRATION_MS,
          };
          this.sessions.set(session.id, session);
          this.codeIndex.set(session.code, session.id);
          client.sessionId = session.id;
          this.send(client, {
            type: 'SESSION_CREATED', sessionId: session.id, code: session.code,
            expiresAt: session.expiresAt, iceServers: await this.iceServers(),
          });
          break;
        }
        case 'JOIN_SESSION': {
          const code = clean(msg.code, 6);
          if (!/^\d{6}$/.test(code)) { this.error(client, 'invalid_code'); return; }
          const sessionId = this.codeIndex.get(code);
          const session = sessionId ? this.sessions.get(sessionId) : undefined;
          if (!session) { this.error(client, 'invalid_code'); return; }
          if (Date.now() > session.expiresAt) {
            this.endSession(session, false); this.error(client, 'expired_code'); return;
          }
          if (session.status !== 'waiting') { this.error(client, 'invalid_code'); return; }
          client.name = clean(msg.name) || client.name;
          client.device = clean(msg.device) || client.device;
          session.viewerId = client.id;
          session.status = 'requested';
          client.sessionId = session.id;
          const host = this.clients.get(session.hostId);
          this.send(client, { type: 'WAITING_APPROVAL', sessionId: session.id, hostName: host?.name });
          // Host must approve; no SDP is relayed before this.
          this.send(host, {
            type: 'CONNECTION_REQUEST', sessionId: session.id,
            viewerName: client.name, viewerDevice: client.device,
          });
          break;
        }
        case 'APPROVE_REQUEST': {
          const session = this.sessions.get(clean(msg.sessionId, 64));
          if (!session || session.hostId !== client.id || session.status !== 'requested') {
            this.error(client, 'invalid_session'); return;
          }
          session.status = 'active';
          const viewer = session.viewerId ? this.clients.get(session.viewerId) : undefined;
          const ice = await this.iceServers();
          this.send(viewer, { type: 'SESSION_ACTIVE', sessionId: session.id, hostName: client.name, iceServers: ice });
          this.send(client, { type: 'SESSION_ACTIVE', sessionId: session.id, viewerName: viewer?.name, iceServers: ice });
          break;
        }
        case 'REJECT_REQUEST': {
          const session = this.sessions.get(clean(msg.sessionId, 64));
          if (!session || session.hostId !== client.id) return;
          const viewer = session.viewerId ? this.clients.get(session.viewerId) : undefined;
          this.error(viewer, 'rejected');
          if (viewer) viewer.sessionId = undefined;
          session.viewerId = undefined;
          session.status = 'waiting';
          session.expiresAt = Date.now() + SESSION_EXPIRATION_MS;
          break;
        }
        case 'OFFER': case 'ANSWER': case 'ICE_CANDIDATE': {
          const session = this.sessions.get(clean(msg.sessionId, 64));
          if (!session || session.status !== 'active') { this.error(client, 'not_approved'); return; }
          if (client.id !== session.hostId && client.id !== session.viewerId) {
            this.error(client, 'not_in_session'); return;
          }
          const peerId = client.id === session.hostId ? session.viewerId : session.hostId;
          const peer = peerId ? this.clients.get(peerId) : undefined;
          // Relay only the fields the peer needs; never log SDP/candidate bodies.
          this.send(peer, { type, sessionId: session.id, sdp: msg.sdp, candidate: msg.candidate });
          break;
        }
        case 'SESSION_END': {
          const session = this.sessions.get(clean(msg.sessionId, 64));
          if (session && (session.hostId === client.id || session.viewerId === client.id)) {
            this.endSession(session, true);
          }
          break;
        }
        default: this.error(client, 'unknown_type');
      }
    });

    const onClose = () => {
      this.clients.delete(client.id);
      if (client.sessionId) {
        const session = this.sessions.get(client.sessionId);
        if (session) this.endSession(session, true);
      }
    };
    serverWs.addEventListener('close', onClose);
    serverWs.addEventListener('error', onClose);

    return new Response(null, { status: 101, webSocket: clientWs });
  }
}

const WATCH_PAGE = `<!DOCTYPE html>
<html lang="bn"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ZyloView — Watch</title>
<style>
body{font-family:system-ui,sans-serif;background:#0F172A;color:#F8FAFC;margin:0;padding:20px;text-align:center}
h1{font-size:22px} input{font-size:28px;letter-spacing:6px;text-align:center;padding:10px;width:220px;border-radius:12px;border:2px solid #2563EB}
button{font-size:18px;padding:12px 28px;border-radius:12px;border:0;background:#2563EB;color:#fff;cursor:pointer}
video{max-width:100%;max-height:75vh;background:#000;border-radius:12px;margin-top:16px}
#status{margin:14px 0;font-size:16px;color:#06B6D4}
</style></head><body>
<h1>ZyloView — Screen দেখুন</h1>
<p>Phone-এর app-এ দেখানো 6-digit code-টা বসান। যিনি screen share করছেন, তিনি Approve চাপলেই screen দেখা যাবে।</p>
<input id="code" inputmode="numeric" maxlength="6" placeholder="------">
<br><br><button id="join">Connect</button>
<div id="status">Code বসিয়ে Connect চাপুন</div>
<video id="v" autoplay playsinline muted></video>
<script>
const $=id=>document.getElementById(id);
let ws,pc,sessionId,iceServers=[{urls:['stun:stun.l.google.com:19302']}];
function status(t){$('status').textContent=t;}
function send(o){ws.send(JSON.stringify(o));}
$('join').onclick=()=>{
  const code=$('code').value.trim();
  if(!/^\\d{6}$/.test(code)){status('ঠিক 6-digit code বসান');return;}
  status('Server-এ connect হচ্ছে...');
  ws=new WebSocket('wss://'+location.host+'/ws');
  ws.onopen=()=>send({type:'AUTH',name:'Web Viewer',device:'Browser'});
  ws.onmessage=async e=>{
    const m=JSON.parse(e.data);
    if(m.type==='AUTH_OK'){send({type:'JOIN_SESSION',code:code,name:'Web Viewer',device:'Browser'});status('Request পাঠানো হয়েছে, Approve-এর অপেক্ষা...');}
    else if(m.type==='WAITING_APPROVAL'){sessionId=m.sessionId;status('Phone-এ Approve চাপুন...');}
    else if(m.type==='SESSION_ACTIVE'){sessionId=m.sessionId;if(m.iceServers)iceServers=m.iceServers;status('Approve হয়েছে, screen আসছে...');startPc();}
    else if(m.type==='OFFER'){await pc.setRemoteDescription({type:'offer',sdp:m.sdp});
      const ans=await pc.createAnswer();await pc.setLocalDescription(ans);
      send({type:'ANSWER',sessionId:sessionId,sdp:ans.sdp});}
    else if(m.type==='ICE_CANDIDATE'&&m.candidate){try{await pc.addIceCandidate(m.candidate);}catch(_){}}
    else if(m.type==='ERROR'){status('সমস্যা: '+m.message);}
    else if(m.type==='SESSION_END'){status('Session শেষ হয়েছে');}
  };
  ws.onclose=()=>status('Connection বন্ধ হয়েছে');
};
function startPc(){
  pc=new RTCPeerConnection({iceServers:iceServers});
  pc.ontrack=e=>{$('v').srcObject=e.streams[0];status('LIVE — screen দেখা যাচ্ছে');};
  pc.onicecandidate=e=>{if(e.candidate)send({type:'ICE_CANDIDATE',sessionId:sessionId,
    candidate:{candidate:e.candidate.candidate,sdpMid:e.candidate.sdpMid,sdpMLineIndex:e.candidate.sdpMLineIndex}});};
  pc.onconnectionstatechange=()=>diag();
  pc.oniceconnectionstatechange=()=>diag();
  setInterval(diag,2000);
}
async function diag(){
  if(!pc)return;
  let bytes=0,frames=0;
  try{const s=await pc.getStats();
    s.forEach(r=>{if(r.type==='inbound-rtp'&&r.kind==='video'){bytes=r.bytesReceived||0;frames=r.framesDecoded||0;}});
  }catch(_){}
  const v=$('v');
  status('ICE: '+pc.iceConnectionState+' | Conn: '+pc.connectionState+
    ' | Video: '+v.videoWidth+'x'+v.videoHeight+' | Data: '+Math.round(bytes/1024)+'KB | Frames: '+frames);
}
</script></body></html>`;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/ice-debug') {
      const out = { appSet: !!env.METERED_APP, app: env.METERED_APP || null,
                    keySet: !!env.METERED_API_KEY, keyLen: (env.METERED_API_KEY || '').length };
      if (env.METERED_APP && env.METERED_API_KEY) {
        try {
          const r = await fetch(
            `https://${env.METERED_APP}.metered.live/api/v1/turn/credentials?apiKey=${encodeURIComponent(env.METERED_API_KEY)}`);
          out.status = r.status;
          const data = await r.json().catch(() => null);
          out.isArray = Array.isArray(data);
          out.count = Array.isArray(data) ? data.length : null;
          out.hasTurn = Array.isArray(data) &&
            data.some(e => JSON.stringify(e.urls || '').includes('turn:'));
          if (!out.hasTurn && data && !Array.isArray(data)) out.keys = Object.keys(data);
        } catch (e) { out.error = String(e && e.message || e); }
      }
      return Response.json(out);
    }
    if (url.pathname === '/watch') {
      return new Response(WATCH_PAGE, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
    }
    if (url.pathname === '/health' || url.pathname === '/ws') {
      // One global signaling room: codes must be unique across all users.
      const id = env.SIGNALING.idFromName('global-v2');
      return env.SIGNALING.get(id).fetch(request);
    }
    return new Response('ZyloView signaling server', { status: 200 });
  },
};
