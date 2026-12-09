async function hashPassword(password) {
  const data = new TextEncoder().encode(password);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, "0")).join("");
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (!url.pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(request);
    }

    const json = (data, status = 200) =>
      new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });

    // 1. SIGNUP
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

    // 2. LOGIN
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

    // Authenticate all routes below
    const authHeader = request.headers.get("Authorization") || "";
    const token = authHeader.replace("Bearer ", "");
    const currentUser = await env.DB.prepare("SELECT id, username FROM users WHERE token = ?").bind(token).first();
    if (!currentUser) return json({ error: "Unauthorized" }, 401);

    // 3. ACCOUNT MANAGEMENT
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
      await env.DB.prepare("DELETE FROM room_members WHERE user_id = ?").bind(currentUser.id).run();
      await env.DB.prepare("DELETE FROM users WHERE id = ?").bind(currentUser.id).run();
      return json({ ok: true });
    }

    // 4. LIST / CREATE / JOIN / LEAVE / DELETE ROOMS (Strictly filtered by membership)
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

    // 5. POLL & SEND MESSAGES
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

      const member = await env.DB.prepare("SELECT 1 FROM room_members WHERE room_id = ? AND user_id = ?").bind(Number(room_id), currentUser.id).first();
      if (!member) return json({ error: "Forbidden" }, 403);

      const msg = await env.DB.prepare(
        "INSERT INTO messages (room_id, username, body) VALUES (?, ?, ?) RETURNING id, username, body, created_at"
      ).bind(Number(room_id), currentUser.username, body.trim()).first();
      return json(msg);
    }

    return json({ error: "Not found" }, 404);
  }
};
