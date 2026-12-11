// The bank's payment authorisation. Runs on the server, so the page cannot skip it.
// It reads the decision the security backend wrote for this session and answers:
//   approved | confirm (extra check needed) | held (paused, bank will call) | blocked (frozen).
const { sameSid, readState } = require("./_lk");

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "POST") { res.status(405).json({ error: "POST only" }); return; }
  const b = req.body && typeof req.body === "object" ? req.body : {};
  const room = String(b.room || "");
  if (!room || !sameSid(room, b.sid)) { res.status(401).json({ error: "bad_session" }); return; }
  const amount = Number(b.amount);
  if (!(amount > 0) || amount > 1e7) { res.status(400).json({ error: "bad_amount" }); return; }
  const action = b.action === "execute" ? "execute" : "check";

  const { meta, monitoring } = await readState(room);
  const level = meta.level || "green";
  const reasons = Array.isArray(meta.reasons) ? meta.reasons.slice(0, 4) : [];
  const base = { level, reasons, monitoring, scam_type: meta.scam_type || "none" };

  if (meta.frozen) {
    res.status(200).json({ ...base, status: "blocked", message: "All payments are frozen because a one-time code or PIN may have been shared. The bank will contact you on your registered number." });
    return;
  }
  if (level === "red") {
    res.status(200).json({ ...base, status: "held", message: "This payment is paused. The bank will call your registered number before anything moves." });
    return;
  }
  if (level === "yellow" && !b.confirmed) {
    res.status(200).json({ ...base, status: "confirm", message: "This payment needs an extra check." });
    return;
  }
  if (action === "execute") {
    res.status(200).json({ ...base, status: "approved", txn: "ORV" + Math.random().toString(36).slice(2, 10).toUpperCase() });
    return;
  }
  res.status(200).json({ ...base, status: "approved" });
};
