import * as http from 'http';
import * as crypto from 'crypto';
import { WebSocketServer, WebSocket } from 'ws';

/**
 * ZyloView signaling server.
 * Consent model: a 6-digit code only lets a viewer REQUEST access. The host must send
 * APPROVE_REQUEST before the server pairs the peers and relays OFFER/ANSWER/ICE.
 * The server never receives video/screen data. Logs contain no SDP bodies.
 */
const PORT = parseInt(process.env.PORT || '8080', 10);
const SESSION_EXPIRATION_MS = parseInt(process.env.SESSION_EXPIRATION || '600', 10) * 1000;
const AUTH_SECRET = process.env.AUTH_SECRET || 'dev-only-change-me';
const TURN_URL = process.env.TURN_URL || '';
const TURN_SECRET = process.env.TURN_SECRET || '';
const STUN_URL = process.env.STUN_URL || 'stun:stun.l.google.com:19302';
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '*').split(',').map(s => s.trim());

interface Client { ws: WebSocket; id: string; name: string; device: string; authed: boolean; sessionId?: string; lastSeen: number; }
interface Session {
  id: string; code: string; hostId: string; viewerId?: string;
  status: 'waiting' | 'requested' | 'active'; quality: string;
  createdAt: number; expiresAt: number;
}
const clients = new Map<string, Client>();
const sessions = new Map<string, Session>();
const codeIndex = new Map<string, string>();
const rate = new Map<string, number[]>();

function send(c: Client | undefined, obj: Record<string, unknown>): void {
  if (c && c.ws.readyState === WebSocket.OPEN) c.ws.send(JSON.stringify(obj));
}
function error(c: Client, message: string): void { send(c, { type: 'ERROR', message }); }
function clean(s: unknown, max = 80): string {
  return typeof s === 'string' ? s.replace(/[<>]/g, '').slice(0, max) : '';
}
function rateLimited(ip: string): boolean {
  const now = Date.now();
  const arr = (rate.get(ip) || []).filter(t => now - t < 60_000);
  arr.push(now); rate.set(ip, arr);
  return arr.length > 60; // max 60 messages/min/IP for session actions is enforced per-type below
}
function issueToken(name: string): string {
  const payload = Buffer.from(JSON.stringify({ name, iat: Date.now() })).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}
function verifyToken(token: string): boolean {
  const [payload, sig] = token.split('.');
  if (!payload || !sig) return false;
  const expected = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
  return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
}
/** coturn REST-style time-limited TURN credentials (use-auth-secret). */
function iceServers(): Array<Record<string, unknown>> {
  const list: Array<Record<string, unknown>> = [{ urls: [STUN_URL] }];
  if (TURN_URL && TURN_SECRET) {
    const expiry = Math.floor(Date.now() / 1000) + 3600;
    const username = `${expiry}:zyloview`;
    const credential = crypto.createHmac('sha1', TURN_SECRET).update(username).digest('base64');
    list.push({ urls: TURN_URL.split(',').map(s => s.trim()), username, credential });
  }
  return list;
}
function newCode(): string {
  for (let i = 0; i < 50; i++) {
    const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
    if (!codeIndex.has(code)) return code;
  }
  throw new Error('code_space_full');
}
function endSession(session: Session, notify: boolean): void {
  sessions.delete(session.id); codeIndex.delete(session.code);
  for (const id of [session.hostId, session.viewerId]) {
    const c = id ? clients.get(id) : undefined;
    if (c) { if (notify) send(c, { type: 'SESSION_END', sessionId: session.id }); c.sessionId = undefined; }
  }
}
setInterval(() => {
  const now = Date.now();
  for (const s of [...sessions.values()]) if (s.status !== 'active' && now > s.expiresAt) endSession(s, true);
  for (const c of clients.values()) if (now - c.lastSeen > 90_000) c.ws.terminate();
}, 15_000).unref();

const server = http.createServer((req, res) => {
  if (req.url === '/health') { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{"ok":true,"service":"zyloview-signaling"}'); return; }
  res.writeHead(404); res.end();
});
const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 64 * 1024 });

wss.on('connection', (ws, req) => {
  const origin = req.headers.origin || '';
  if (!ALLOWED_ORIGINS.includes('*') && origin && !ALLOWED_ORIGINS.includes(origin)) { ws.close(4403, 'origin'); return; }
  const ip = req.socket.remoteAddress || 'unknown';
  const client: Client = { ws, id: crypto.randomUUID(), name: 'Guest', device: '', authed: false, lastSeen: Date.now() };
  clients.set(client.id, client);
  let actionCount = 0;

  ws.on('message', (raw) => {
    client.lastSeen = Date.now();
    let msg: Record<string, unknown>;
    try { msg = JSON.parse(raw.toString()); } catch { error(client, 'bad_json'); return; }
    const type = clean(msg.type, 32);

    if (type === 'PING') { send(client, { type: 'PONG' }); return; }
    if (type === 'AUTH') {
      client.name = clean(msg.name) || 'Guest';
      client.device = clean(msg.device);
      const token = clean(msg.token, 512);
      client.authed = token ? verifyToken(token) : true; // guest token issued below; Firebase ID tokens can be verified here in production
      send(client, { type: 'AUTH_OK', token: issueToken(client.name) });
      return;
    }
    if (!client.authed) { error(client, 'not_authenticated'); return; }
    if (['CREATE_SESSION', 'JOIN_SESSION'].includes(type)) {
      if (rateLimited(ip) || ++actionCount > 20) { error(client, 'rate_limited'); return; }
    }

    switch (type) {
      case 'CREATE_SESSION': {
        const session: Session = {
          id: crypto.randomUUID(), code: newCode(), hostId: client.id, status: 'waiting',
          quality: clean(msg.quality, 16) || 'MEDIUM',
          createdAt: Date.now(), expiresAt: Date.now() + SESSION_EXPIRATION_MS,
        };
        sessions.set(session.id, session); codeIndex.set(session.code, session.id);
        client.sessionId = session.id;
        send(client, { type: 'SESSION_CREATED', sessionId: session.id, code: session.code,
          expiresAt: session.expiresAt, iceServers: iceServers() });
        break;
      }
      case 'JOIN_SESSION': {
        const code = clean(msg.code, 6);
        if (!/^\d{6}$/.test(code)) { error(client, 'invalid_code'); return; }
        const sessionId = codeIndex.get(code);
        const session = sessionId ? sessions.get(sessionId) : undefined;
        if (!session) { error(client, 'invalid_code'); return; }
        if (Date.now() > session.expiresAt) { endSession(session, false); error(client, 'expired_code'); return; }
        if (session.status !== 'waiting') { error(client, 'invalid_code'); return; }
        client.name = clean(msg.name) || client.name;
        client.device = clean(msg.device) || client.device;
        session.viewerId = client.id; session.status = 'requested';
        client.sessionId = session.id;
        const host = clients.get(session.hostId);
        send(client, { type: 'WAITING_APPROVAL', sessionId: session.id, hostName: host?.name });
        // Host must approve; no SDP is relayed before this.
        send(host, { type: 'CONNECTION_REQUEST', sessionId: session.id,
          viewerName: client.name, viewerDevice: client.device });
        break;
      }
      case 'APPROVE_REQUEST': {
        const session = sessions.get(clean(msg.sessionId, 64));
        if (!session || session.hostId !== client.id || session.status !== 'requested') { error(client, 'invalid_session'); return; }
        session.status = 'active';
        const viewer = session.viewerId ? clients.get(session.viewerId) : undefined;
        send(viewer, { type: 'SESSION_ACTIVE', sessionId: session.id, hostName: client.name, iceServers: iceServers() });
        send(client, { type: 'SESSION_ACTIVE', sessionId: session.id, viewerName: viewer?.name, iceServers: iceServers() });
        break;
      }
      case 'REJECT_REQUEST': {
        const session = sessions.get(clean(msg.sessionId, 64));
        if (!session || session.hostId !== client.id) return;
        const viewer = session.viewerId ? clients.get(session.viewerId) : undefined;
        error(viewer as Client, 'rejected');
        if (viewer) viewer.sessionId = undefined;
        session.viewerId = undefined; session.status = 'waiting';
        session.expiresAt = Date.now() + SESSION_EXPIRATION_MS;
        break;
      }
      case 'OFFER': case 'ANSWER': case 'ICE_CANDIDATE': {
        const session = sessions.get(clean(msg.sessionId, 64));
        if (!session || session.status !== 'active') { error(client, 'not_approved'); return; }
        const peerId = client.id === session.hostId ? session.viewerId : session.hostId;
        if (client.id !== session.hostId && client.id !== session.viewerId) { error(client, 'not_in_session'); return; }
        const peer = peerId ? clients.get(peerId) : undefined;
        // Relay only the fields the peer needs; never log SDP/candidate bodies.
        send(peer, { type, sessionId: session.id, sdp: msg.sdp, candidate: msg.candidate });
        break;
      }
      case 'SESSION_END': {
        const session = sessions.get(clean(msg.sessionId, 64));
        if (session && (session.hostId === client.id || session.viewerId === client.id)) endSession(session, true);
        break;
      }
      default: error(client, 'unknown_type');
    }
  });

  ws.on('close', () => {
    clients.delete(client.id);
    if (client.sessionId) {
      const session = sessions.get(client.sessionId);
      if (session) endSession(session, true);
    }
  });
});

server.listen(PORT, () => console.log(`ZyloView signaling listening on :${PORT} (ws path /ws, health /health)`));
