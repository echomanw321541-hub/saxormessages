async function hashPassword(password) {
  const data = new TextEncoder().encode(password);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, "0")).join("");
}

function b64UrlEncode(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let str = "";
  for (let i = 0; i < bytes.length; i++) str += String.fromCharCode(bytes[i]);
  return btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64UrlDecode(str) {
  const pad = "=".repeat((4 - (str.length % 4)) % 4);
  const b64 = (str + pad).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function concatBytes(...arrays) {
  const total = arrays.reduce((acc, a) => acc + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) { out.set(a, offset); offset += a.length; }
  return out;
}

async function hkdf(salt, ikm, info, length) {
  const key = await crypto.subtle.importKey("raw", salt, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const prk = new Uint8Array(await crypto.subtle.sign("HMAC", key, ikm));
  const prkKey = await crypto.subtle.importKey("raw", prk, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const okm = new Uint8Array(await crypto.subtle.sign("HMAC", prkKey, concatBytes(info, new Uint8Array([1]))));
  return okm.slice(0, length);
}

async function sendWebPush(sub, payloadObj, env) {
  if (!env.VAPID_PUBLIC_KEY || !env.VAPID_PRIVATE_JWK) return;

  const endpointUrl = new URL(sub.endpoint);
  const aud = endpointUrl.origin;
  const header = b64UrlEncode(new TextEncoder().encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const claims = b64UrlEncode(new TextEncoder().encode(JSON.stringify({
    aud,
    exp: Math.floor(Date.now() / 1000) + 12 * 3600,
    sub: "mailto:admin@example.com"
  })));
  const unsignedJwt = header + "." + claims;

  const vapidPrivKey = await crypto.subtle.importKey(
    "jwk",
    JSON.parse(env.VAPID_PRIVATE_JWK),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, vapidPrivKey, new TextEncoder().encode(unsignedJwt));
  const jwt = unsignedJwt + "." + b64UrlEncode(sig);

  const localKeyPair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const localPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", localKeyPair.publicKey));
  const clientPubRaw = b64UrlDecode(sub.p256dh);
  const clientAuth = b64UrlDecode(sub.auth);

  const clientPubKey = await crypto.subtle.importKey("raw", clientPubRaw, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const sharedSecret = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: clientPubKey }, localKeyPair.privateKey, 256));

  const authInfo = concatBytes(new TextEncoder().encode("WebPush: info\0"), clientPubRaw, localPubRaw);
  const ikm = await hkdf(clientAuth, sharedSecret, authInfo, 32);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, new TextEncoder().encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, ikm, new TextEncoder().encode("Content-Encoding: nonce\0"), 12);

  const plaintext = concatBytes(new TextEncoder().encode(JSON.stringify(payloadObj)), new Uint8Array([2]));
  const aesKey = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, aesKey, plaintext));

  const rs = new Uint8Array(4);
  new DataView(rs.buffer).setUint32(0, 4096, false);
  const recordHeader = concatBytes(salt, rs, new Uint8Array([localPubRaw.length]), localPubRaw);
  const body = concatBytes(recordHeader, ciphertext);

  const res = await fetch(sub.endpoint, {
    method: "POST",
    headers: {
      "Authorization": "vapid t=" + jwt + ", k=" + env.VAPID_PUBLIC_KEY,
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
      "TTL": "86400"
    },
    body
  });

  if (res.status === 404 || res.status === 410) {
    await env.DB.prepare("DELETE FROM push_subscriptions WHERE endpoint = ?").bind(sub.endpoint).run();
  }
}
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (!url.pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(request);
    }

    const json = (data, status = 200) =>
      new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });

    if (url.pathname === "/api/signup" && request.method === "POST") {
      const { username, password } = await request.json();
      if (!username?.trim() || !password) return json({ error: "Missing fields" }, 400);

      const token = crypto.randomUUID();
      const pwHash = await hashPassword(password);

      try {
        const user = await env.DB.prepare(
          "INSERT INTO users (username, password_hash, token) VALUES (?, ?, ?) RETURNING id, username, token"
        ).bind(username.trim(), pwHash, token).first();

        await env.DB.prepare("INSERT OR IGNORE INTO room_members (room_id, user_id) VALUES (1, ?)").bind(user.id).run();
        return json(user);
      } catch {
        return json({ error: "Username already taken" }, 409);
      }
    }

    if (url.pathname === "/api/login" && request.method === "POST") {
      const { username, password } = await request.json();
      const pwHash = await hashPassword(password);
      const user = await env.DB.prepare(
        "SELECT id, username FROM users WHERE username = ? AND password_hash = ?"
      ).bind(username.trim(), pwHash).first();

      if (!user) return json({ error: "Invalid credentials" }, 401);

      const token = crypto.randomUUID();
      await env.DB.prepare("UPDATE users SET token = ? WHERE id = ?").bind(token, user.id).run();
      return json({ ...user, token });
    }

    const authHeader = request.headers.get("Authorization") || "";
    const token = authHeader.replace("Bearer ", "");
    const currentUser = await env.DB.prepare("SELECT id, username FROM users WHERE token = ?").bind(token).first();
    if (!currentUser) return json({ error: "Unauthorized" }, 401);

    if (url.pathname === "/api/push/vapid-key" && request.method === "GET") {
      return json({ publicKey: env.VAPID_PUBLIC_KEY || "" });
    }

    if (url.pathname === "/api/push/subscribe" && request.method === "POST") {
      const { endpoint, keys } = await request.json();
      if (!endpoint || !keys?.p256dh || !keys?.auth) return json({ error: "Invalid subscription" }, 400);
      await env.DB.prepare(
        "INSERT INTO push_subscriptions (user_id, endpoint, p256dh, auth) VALUES (?, ?, ?, ?) ON CONFLICT(endpoint) DO UPDATE SET user_id = excluded.user_id, p256dh = excluded.p256dh, auth = excluded.auth"
      ).bind(currentUser.id, endpoint, keys.p256dh, keys.auth).run();
      return json({ ok: true });
    }

    if (url.pathname === "/api/push/unsubscribe" && request.method === "POST") {
      const { endpoint } = await request.json();
      if (endpoint) {
        await env.DB.prepare("DELETE FROM push_subscriptions WHERE endpoint = ? AND user_id = ?").bind(endpoint, currentUser.id).run();
      }
      return json({ ok: true });
    }

    if (url.pathname === "/api/me" && request.method === "GET") {
      return json({ id: currentUser.id, username: currentUser.username });
    }

    if (url.pathname === "/api/account/update" && request.method === "POST") {
      const { new_username, new_password } = await request.json();
      try {
        if (new_username?.trim() && new_username.trim() !== currentUser.username) {
          await env.DB.prepare("UPDATE users SET username = ? WHERE id = ?").bind(new_username.trim(), currentUser.id).run();
          await env.DB.prepare("UPDATE messages SET username = ? WHERE username = ?").bind(new_username.trim(), currentUser.username).run();
          currentUser.username = new_username.trim();
        }
        if (new_password?.trim()) {
          const pwHash = await hashPassword(new_password.trim());
          await env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?").bind(pwHash, currentUser.id).run();
        }
        return json({ id: currentUser.id, username: currentUser.username });
      } catch {
        return json({ error: "Username already taken" }, 409);
      }
    }

    if (url.pathname === "/api/account/delete" && request.method === "POST") {
      await env.DB.prepare("DELETE FROM push_subscriptions WHERE user_id = ?").bind(currentUser.id).run();
      await env.DB.prepare("DELETE FROM room_members WHERE user_id = ?").bind(currentUser.id).run();
      await env.DB.prepare("DELETE FROM users WHERE id = ?").bind(currentUser.id).run();
      return json({ ok: true });
    }
    if (url.pathname === "/api/rooms" && request.method === "GET") {
      const { results } = await env.DB.prepare(
        "SELECT DISTINCT r.id, r.name, r.invite_code, r.created_by FROM rooms r INNER JOIN room_members rm ON r.id = rm.room_id WHERE rm.user_id = ?"
      ).bind(currentUser.id).all();
      return json(results);
    }

    if (url.pathname === "/api/rooms" && request.method === "POST") {
      const { name } = await request.json();
      if (!name?.trim()) return json({ error: "Group name required" }, 400);
      const inviteCode = crypto.randomUUID().slice(0, 6);
      const room = await env.DB.prepare(
        "INSERT INTO rooms (name, invite_code, created_by) VALUES (?, ?, ?) RETURNING id, name, invite_code, created_by"
      ).bind(name.trim(), inviteCode, currentUser.id).first();
      await env.DB.prepare("INSERT INTO room_members (room_id, user_id) VALUES (?, ?)").bind(room.id, currentUser.id).run();
      return json(room);
    }

    if (url.pathname === "/api/rooms/join" && request.method === "POST") {
      const { invite_code } = await request.json();
      const room = await env.DB.prepare(
        "SELECT id, name, invite_code, created_by FROM rooms WHERE invite_code = ?"
      ).bind(invite_code?.trim()).first();
      if (!room) return json({ error: "Invalid invite code" }, 404);
      await env.DB.prepare("INSERT OR IGNORE INTO room_members (room_id, user_id) VALUES (?, ?)").bind(room.id, currentUser.id).run();
      return json(room);
    }

    if (url.pathname === "/api/rooms/leave" && request.method === "POST") {
      const { room_id } = await request.json();
      if (Number(room_id) === 1) return json({ error: "Cannot leave General" }, 400);
      await env.DB.prepare("DELETE FROM room_members WHERE room_id = ? AND user_id = ?").bind(Number(room_id), currentUser.id).run();
      return json({ ok: true });
    }

    if (url.pathname === "/api/rooms/delete" && request.method === "POST") {
      const { room_id } = await request.json();
      if (Number(room_id) === 1) return json({ error: "Cannot delete General" }, 400);
      const room = await env.DB.prepare("SELECT created_by FROM rooms WHERE id = ?").bind(Number(room_id)).first();
      if (!room || Number(room.created_by) !== Number(currentUser.id)) {
        return json({ error: "Only the creator can delete this group" }, 403);
      }
      await env.DB.prepare("DELETE FROM messages WHERE room_id = ?").bind(Number(room_id)).run();
      await env.DB.prepare("DELETE FROM room_members WHERE room_id = ?").bind(Number(room_id)).run();
      await env.DB.prepare("DELETE FROM rooms WHERE id = ?").bind(Number(room_id)).run();
      return json({ ok: true });
    }

    if (url.pathname === "/api/messages" && request.method === "GET") {
      const roomId = Number(url.searchParams.get("room_id"));
      const sinceId = Number(url.searchParams.get("since_id") || 0);

      const member = await env.DB.prepare("SELECT 1 FROM room_members WHERE room_id = ? AND user_id = ?").bind(roomId, currentUser.id).first();
      if (!member) return json({ error: "Forbidden" }, 403);

      const { results } = await env.DB.prepare(
        "SELECT id, username, body, created_at FROM messages WHERE room_id = ? AND id > ? ORDER BY id ASC LIMIT 50"
      ).bind(roomId, sinceId).all();
      return json(results);
    }

    if (url.pathname === "/api/messages" && request.method === "POST") {
      const { room_id, body } = await request.json();
      if (!body?.trim()) return json({ error: "Empty message" }, 400);

      const roomId = Number(room_id);
      const member = await env.DB.prepare("SELECT 1 FROM room_members WHERE room_id = ? AND user_id = ?").bind(roomId, currentUser.id).first();
      if (!member) return json({ error: "Forbidden" }, 403);

      const msg = await env.DB.prepare(
        "INSERT INTO messages (room_id, username, body) VALUES (?, ?, ?) RETURNING id, username, body, created_at"
      ).bind(roomId, currentUser.username, body.trim()).first();

      const room = await env.DB.prepare("SELECT name FROM rooms WHERE id = ?").bind(roomId).first();
      const { results: subs } = await env.DB.prepare(
        "SELECT ps.endpoint, ps.p256dh, ps.auth FROM push_subscriptions ps INNER JOIN room_members rm ON ps.user_id = rm.user_id WHERE rm.room_id = ? AND rm.user_id != ?"
      ).bind(roomId, currentUser.id).all();

      if (subs.length > 0) {
        const pushPayload = {
          title: (room?.name || "Messages") + " • @" + currentUser.username,
          body: msg.body,
          tag: "room-" + roomId
        };
        ctx.waitUntil(Promise.allSettled(subs.map(s => sendWebPush(s, pushPayload, env))));
      }

      return json(msg);
    }

    return json({ error: "Not found" }, 404);
  }
};
