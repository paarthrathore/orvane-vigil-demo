// Vercel serverless function: gives the demo page a short-lived key to join a LiveKit room.
// Needs three environment variables set in Vercel: LIVEKIT_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET.
const { AccessToken } = require("livekit-server-sdk");

module.exports = async (req, res) => {
  const { LIVEKIT_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET } = process.env;
  if (!LIVEKIT_URL || !LIVEKIT_API_KEY || !LIVEKIT_API_SECRET) {
    res.status(500).json({ error: "Server is missing LiveKit settings." });
    return;
  }
  // Be forgiving about how the URL was pasted: always hand the browser a wss:// address.
  const host = LIVEKIT_URL.trim().replace(/^[a-z]*:?\/\//i, "").replace(/\/+$/, "");
  const url = "wss://" + host;
  const id = Math.random().toString(36).slice(2, 8);
  const room = "vigil-" + id;
  const identity = "customer-" + id;
  const at = new AccessToken(LIVEKIT_API_KEY, LIVEKIT_API_SECRET, {
    identity,
    ttl: "10m", // short-lived
  });
  at.addGrant({
    room,
    roomJoin: true,
    canPublish: true,
    canSubscribe: true,
    canPublishData: true,
  });
  const token = await at.toJwt();
  res.setHeader("Cache-Control", "no-store");
  res.status(200).json({ token, url, room });
};
