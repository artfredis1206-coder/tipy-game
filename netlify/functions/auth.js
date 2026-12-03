const crypto = require("crypto");
const admin = require("firebase-admin");

if (!admin.apps.length) {
  const key = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
  admin.initializeApp({
    credential: admin.credential.cert(key)
  });
}

exports.handler = async (event) => {
  if (event.httpMethod !== "POST") {
    return { statusCode: 405, body: "Method Not Allowed" };
  }

  try {
    const body = JSON.parse(event.body || "{}");
    const params = new URLSearchParams(body.initData || "");
    const hash = params.get("hash");
    if (!hash) throw new Error("Missing hash");

    params.delete("hash");

    const authDate = Number(params.get("auth_date"));
    if (!authDate || Math.abs(Date.now()/1000-authDate) > 86400) {
      throw new Error("Expired initData");
    }

    const check = [...params.entries()]
      .sort(([a],[b]) => a.localeCompare(b))
      .map(([k,v]) => `${k}=${v}`).join("\n");

    const secret = crypto.createHmac("sha256", "WebAppData")
      .update(process.env.BOT_TOKEN).digest();

    const expected = crypto.createHmac("sha256", secret)
      .update(check).digest("hex");

    if (expected !== hash) throw new Error("Invalid signature");

    const user = JSON.parse(params.get("user") || "null");
    if (!user?.id) throw new Error("No Telegram user");

    const customToken = await admin.auth().createCustomToken(
      `tg_${user.id}`,
      { telegramId: String(user.id), username: user.username || "" }
    );

    return {
      statusCode: 200,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ customToken })
    };
  } catch (e) {
    return {
      statusCode: 401,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: "Telegram auth failed" })
    };
  }
};
