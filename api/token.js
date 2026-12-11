// Starts a protected app session: gives the page a short-lived key to join its own private room.
// Needs LIVEKIT_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET. Optional: DEMO_CODE (an access code for shared demos).
const { AccessToken } = require("livekit-server-sdk");
const { wssUrl, sidFor } = require("./_lk");

module.exports = async (req, res) => {
  const { LIVEKIT_URL, LIVEKIT_API_KEY, LIVEKIT_API_SECRET, DEMO_CODE } = process.env;
  if (!LIVEKIT_URL || !LIVEKIT_API_KEY || !LIVEKIT_API_SECRET) {
    res.status(500).json({ error: "Server is missing LiveKit settings." });
    return;
  }
  if (DEMO_CODE && String((req.query && req.query.code) || "") !== DEMO_CODE) {
    res.status(401).json({ error: "code_required" });
    return;
  }
  const id = Math.random().toString(36).slice(2, 8);
  const room = "orvane-" + id;
  const at = new AccessToken(LIVEKIT_API_KEY, LIVEKIT_API_SECRET, { identity: "customer-" + id, ttl: "10m" });
  at.addGrant({ room, roomJoin: true, canPublish: true, canSubscribe: true, canPublishData: true });
  const token = await at.toJwt();
  res.setHeader("Cache-Control", "no-store");
  res.status(200).json({ token, url: wssUrl(LIVEKIT_URL), room, sid: sidFor(room) });
};
