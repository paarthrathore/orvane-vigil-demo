// Shared helpers for the bank's server functions (files starting with _ are not public routes).
const crypto = require("crypto");
const { RoomServiceClient } = require("livekit-server-sdk");

const hostOf = (u) => String(u || "").trim().replace(/^[a-z]*:?\/\//i, "").replace(/\/+$/, "");
const wssUrl = (u) => "wss://" + hostOf(u);
const httpsUrl = (u) => "https://" + hostOf(u);

// A signed session id so a visitor cannot ask about someone else's room.
function sidFor(room) {
  return crypto.createHmac("sha256", process.env.LIVEKIT_API_SECRET || "").update(String(room)).digest("hex").slice(0, 32);
}
function sameSid(room, sid) {
  const a = Buffer.from(sidFor(room)), b = Buffer.from(String(sid || ""));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// What the security backend decided for this session, and whether it is online.
async function readState(room) {
  const svc = new RoomServiceClient(httpsUrl(process.env.LIVEKIT_URL), process.env.LIVEKIT_API_KEY, process.env.LIVEKIT_API_SECRET);
  let meta = {}, monitoring = false;
  try {
    const rooms = await svc.listRooms([room]);
    if (rooms[0] && rooms[0].metadata) meta = JSON.parse(rooms[0].metadata);
    const parts = await svc.listParticipants(room);
    monitoring = parts.some((p) => p.kind === 4); // 4 = AGENT
  } catch (e) { /* room not created yet, or LiveKit unreachable */ }
  return { meta, monitoring };
}

module.exports = { wssUrl, sidFor, sameSid, readState };
