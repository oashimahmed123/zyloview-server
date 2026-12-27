# ZyloView signaling server
Node.js + TypeScript WebSocket signaling. Relays session codes, approval, SDP and ICE only — never video.

## Run locally
```bash
npm install
npm run build
AUTH_SECRET=dev-secret npm start   # ws://localhost:8080/ws , health: /health
```
Same-Wi-Fi phone test: find your PC LAN IP, set app Settings server URL to `ws://192.168.x.x:8080/ws`.

## Deploy free on Render
See `../render.yaml` and `../docs/DEPLOYMENT.md`. Free tier sleeps after ~15 min idle.
App server URL then: `wss://zyloview-signaling.onrender.com/ws`

## Docker + coturn (TURN)
`docker compose up -d` with AUTH_SECRET/TURN_SECRET/TURN_DOMAIN set. See docs/DEPLOYMENT.md.
