const CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Owner-Hash, X-Session-Token"
};

function jsonResponse(data, status = 200) {
    return new Response(JSON.stringify(data), {
        status,
        headers: {
            "Content-Type": "application/json; charset=utf-8",
            ...CORS_HEADERS
        }
    });
}

async function getConfigValue(db, key) {
    const row = await db.prepare("SELECT value FROM system_config WHERE key = ?").bind(key).first();
    return row ? row.value : null;
}

async function setConfigValue(db, key, value) {
    const now = new Date().toISOString();
    await db.prepare(
        "INSERT INTO system_config (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at"
    ).bind(key, value, now).run();
}

async function verifyOwner(request, env) {
    const providedHash = (request.headers.get("X-Owner-Hash") || "").trim().toLowerCase();
    if (!providedHash) return false;

    const storedHash = (await getConfigValue(env.DB, "owner_password_hash")) || (env.OWNER_PASSWORD_HASH || "").trim().toLowerCase();
    if (!storedHash) return false;
    return providedHash === storedHash;
}

export default {
    async fetch(request, env) {
        if (request.method === "OPTIONS") {
            return new Response(null, { status: 204, headers: CORS_HEADERS });
        }

        const url = new URL(request.url);
        const path = url.pathname.replace(/\/+$/, "") || "/";
        const method = request.method;

        try {
            // 1. Estado global del sistema y del Owner (sincronizado entre todos los dispositivos)
            if (path === "/api/system/status" && method === "GET") {
                const storedHash = await getConfigValue(env.DB, "owner_password_hash");
                const envHash = (env.OWNER_PASSWORD_HASH || "").trim();
                const isConfigured = Boolean(storedHash || envHash);

                const lockRaw = await getConfigValue(env.DB, "owner_active_session");
                let ownerOnline = false;
                let activeSessionId = null;

                if (lockRaw) {
                    try {
                        const parsed = JSON.parse(lockRaw);
                        // Si el heartbeat tiene menos de 25 segundos, sigue en línea
                        if (parsed && parsed.expiresAt && Date.now() < parsed.expiresAt) {
                            ownerOnline = true;
                            activeSessionId = parsed.sessionId;
                        }
                    } catch (_) {}
                }

                return jsonResponse({
                    ok: true,
                    ownerConfigured: isConfigured,
                    ownerOnline,
                    activeSessionId
                });
            }

            // 2. Configurar contraseña inicial del Owner (solo funciona si aún no existe ninguna en D1)
            if (path === "/api/owner/setup" && method === "POST") {
                const existing = await getConfigValue(env.DB, "owner_password_hash");
                if (existing || (env.OWNER_PASSWORD_HASH || "").trim()) {
                    return jsonResponse({ ok: false, error: "La clave del Owner ya fue configurada globalmente." }, 403);
                }
                const body = await request.json();
                const hash = (body.passwordHash || "").trim().toLowerCase();
                if (!hash || hash.length !== 64) {
                    return jsonResponse({ ok: false, error: "Hash criptográfico inválido." }, 400);
                }
                await setConfigValue(env.DB, "owner_password_hash", hash);
                return jsonResponse({ ok: true });
            }

            // 3. Iniciar sesión del Owner + bloqueo global exclusivo entre dispositivos
            if (path === "/api/owner/login" && method === "POST") {
                const body = await request.json();
                const hash = (body.passwordHash || "").trim().toLowerCase();
                const sessionId = (body.sessionId || "").trim();

                const storedHash = (await getConfigValue(env.DB, "owner_password_hash")) || (env.OWNER_PASSWORD_HASH || "").trim().toLowerCase();
                if (!storedHash) {
                    return jsonResponse({ ok: false, code: "NOT_CONFIGURED", error: "Clave del Owner no configurada." }, 400);
                }
                if (hash !== storedHash) {
                    return jsonResponse({ ok: false, code: "INVALID_KEY", error: "Contraseña incorrecta." }, 401);
                }

                // Verificar si ya hay otra sesión activa del Owner en otro dispositivo/pestaña
                const lockRaw = await getConfigValue(env.DB, "owner_active_session");
                if (lockRaw) {
                    try {
                        const parsed = JSON.parse(lockRaw);
                        if (parsed && parsed.expiresAt && Date.now() < parsed.expiresAt && parsed.sessionId !== sessionId) {
                            return jsonResponse({
                                ok: false,
                                code: "OWNER_ONLINE",
                                error: "El Owner está en línea actualmente"
                            }, 423);
                        }
                    } catch (_) {}
                }

                await setConfigValue(env.DB, "owner_active_session", JSON.stringify({
                    sessionId,
                    expiresAt: Date.now() + 25000
                }));

                return jsonResponse({ ok: true });
            }

            // 4. Heartbeat y cierre inmediato de sesión del Owner
            if (path === "/api/owner/heartbeat" && method === "POST") {
                const isOwner = await verifyOwner(request, env);
                if (!isOwner) return jsonResponse({ ok: false }, 401);
                const body = await request.json();
                await setConfigValue(env.DB, "owner_active_session", JSON.stringify({
                    sessionId: body.sessionId,
                    expiresAt: Date.now() + 25000
                }));
                return jsonResponse({ ok: true });
            }

            if (path === "/api/owner/logout" && method === "POST") {
                const body = await request.json().catch(() => ({}));
                const lockRaw = await getConfigValue(env.DB, "owner_active_session");
                if (lockRaw) {
                    try {
                        const parsed = JSON.parse(lockRaw);
                        if (!body.sessionId || parsed.sessionId === body.sessionId) {
                            await setConfigValue(env.DB, "owner_active_session", "");
                        }
                    } catch (_) {
                        await setConfigValue(env.DB, "owner_active_session", "");
                    }
                }
                return jsonResponse({ ok: true });
            }

            // 5. Cambiar clave del Owner desde su consola
            if (path === "/api/owner/change-password" && method === "POST") {
                const isOwner = await verifyOwner(request, env);
                if (!isOwner) return jsonResponse({ ok: false, error: "No autorizado" }, 401);
                const body = await request.json();
                const newHash = (body.newPasswordHash || "").trim().toLowerCase();
                if (!newHash || newHash.length !== 64) {
                    return jsonResponse({ ok: false, error: "Hash inválido" }, 400);
                }
                await setConfigValue(env.DB, "owner_password_hash", newHash);
                return jsonResponse({ ok: true });
            }

            // 6. Autenticación de miembros en cualquier dispositivo (Paso 1: verificar código ORX)
            if (path === "/api/auth/check-code" && method === "POST") {
                const body = await request.json();
                const code = (body.code || "").trim().toUpperCase();
                const user = await env.DB.prepare(
                    "SELECT id, name, nickname, role, password_hash, reset_requested, avatar, created_at FROM users WHERE UPPER(id) = ?"
                ).bind(code).first();

                if (!user) {
                    return jsonResponse({ ok: false, error: "Código ORX no encontrado." }, 404);
                }
                if (user.role === "OWNER") {
                    return jsonResponse({ ok: false, error: "Credencial reservada exclusivamente para el acceso privado del Owner." }, 403);
                }

                const needsPasswordSetup = !user.password_hash || user.reset_requested === 1;
                return jsonResponse({
                    ok: true,
                    needsPasswordSetup,
                    user: {
                        id: user.id,
                        name: user.name,
                        nickname: user.nickname || "",
                        role: user.role,
                        avatar: user.avatar || "",
                        created_at: user.created_at
                    }
                });
            }

            // 7. Paso 2: crear contraseña por primera vez (o tras aprobación del Owner) o iniciar sesión
            if (path === "/api/auth/member-login" && method === "POST") {
                const body = await request.json();
                const code = (body.code || "").trim().toUpperCase();
                const passwordHash = (body.passwordHash || "").trim().toLowerCase();
                const mode = body.mode || "login"; // "setup" | "login"

                const user = await env.DB.prepare(
                    "SELECT * FROM users WHERE UPPER(id) = ?"
                ).bind(code).first();

                if (!user || user.role === "OWNER") {
                    return jsonResponse({ ok: false, error: "Acceso denegado." }, 403);
                }

                if (mode === "setup") {
                    if (user.password_hash && user.reset_requested !== 1) {
                        return jsonResponse({ ok: false, error: "Este usuario ya tiene contraseña configurada." }, 400);
                    }
                    await env.DB.prepare(
                        "UPDATE users SET password_hash = ?, reset_requested = 0 WHERE id = ?"
                    ).bind(passwordHash, user.id).run();
                } else {
                    if (!user.password_hash || user.reset_requested === 1) {
                        return jsonResponse({ ok: false, error: "Debes configurar una nueva contraseña primero." }, 400);
                    }
                    if (user.password_hash !== passwordHash) {
                        return jsonResponse({ ok: false, error: "Contraseña incorrecta." }, 401);
                    }
                }

                return jsonResponse({
                    ok: true,
                    user: {
                        id: user.id,
                        name: user.name,
                        nickname: user.nickname || "",
                        role: user.role,
                        avatar: user.avatar || "",
                        created_at: user.created_at
                    }
                });
            }

            // 8. Solicitud de restablecimiento de contraseña ("Olvidé mi contraseña")
            if (path === "/api/auth/request-reset" && method === "POST") {
                const body = await request.json();
                const code = (body.code || "").trim().toUpperCase();
                const user = await env.DB.prepare("SELECT id, name, role FROM users WHERE UPPER(id) = ?").bind(code).first();

                if (!user || user.role === "OWNER") {
                    return jsonResponse({ ok: false, error: "Código ORX no válido." }, 404);
                }

                const notifId = "NTF-" + Date.now();
                const message = `${user.name} ${user.id} SOLICITÓ CAMBIAR SU CONTRASEÑA`;
                const now = new Date().toISOString();

                await env.DB.prepare(
                    "INSERT INTO notifications (id, type, user_id, user_name, message, resolved, created_at) VALUES (?, 'PASSWORD_RESET', ?, ?, ?, 0, ?)"
                ).bind(notifId, user.id, user.name, message, now).run();

                return jsonResponse({ ok: true, message: "Solicitud enviada al Owner." });
            }

            // 9. Actualizar perfil propio (foto y sobrenombre)
            if (path === "/api/users/profile" && method === "PATCH") {
                const body = await request.json();
                const code = (body.id || "").trim().toUpperCase();
                const nickname = (body.nickname || "").trim();
                const avatar = body.avatar || "";

                await env.DB.prepare(
                    "UPDATE users SET nickname = ?, avatar = ? WHERE UPPER(id) = ?"
                ).bind(nickname, avatar, code).run();

                const updated = await env.DB.prepare(
                    "SELECT id, name, nickname, role, avatar, created_at FROM users WHERE UPPER(id) = ?"
                ).bind(code).first();

                return jsonResponse({ ok: true, user: updated });
            }

            // 10. Gestión de usuarios (Owner)
            if (path === "/api/users" && method === "GET") {
                const isOwner = await verifyOwner(request, env);
                if (!isOwner) return jsonResponse({ ok: false, error: "No autorizado" }, 401);
                const { results } = await env.DB.prepare(
                    "SELECT id, name, nickname, role, reset_requested, avatar, created_at FROM users ORDER BY created_at DESC"
                ).all();
                return jsonResponse({ ok: true, users: results });
            }

            if (path === "/api/users" && method === "POST") {
                const isOwner = await verifyOwner(request, env);
                if (!isOwner) return jsonResponse({ ok: false, error: "No autorizado" }, 401);
                const body = await request.json();
                const id = (body.id || "").trim().toUpperCase();
                const name = (body.name || "").trim();
                const nickname = (body.nickname || "").trim();
                const role = (body.role || "MEMBER").trim().toUpperCase();

                if (!id || !name) {
                    return jsonResponse({ ok: false, error: "Faltan datos obligatorios." }, 400);
                }

                const dup = await env.DB.prepare("SELECT id FROM users WHERE UPPER(id) = ?").bind(id).first();
                if (dup) {
                    return jsonResponse({ ok: false, error: "El código ORX ya existe." }, 409);
                }

                const now = new Date().toISOString();
                await env.DB.prepare(
                    "INSERT INTO users (id, name, nickname, role, password_hash, reset_requested, avatar, created_at) VALUES (?, ?, ?, ?, '', 0, '', ?)"
                ).bind(id, name, nickname, role, now).run();

                return jsonResponse({ ok: true, user: { id, name, nickname, role, created_at: now } }, 201);
            }

            if (path.startsWith("/api/users/") && method === "DELETE") {
                const isOwner = await verifyOwner(request, env);
                if (!isOwner) return jsonResponse({ ok: false, error: "No autorizado" }, 401);
                const targetId = decodeURIComponent(path.replace("/api/users/", "")).toUpperCase();
                if (targetId === "ORX-OWNER-001") {
                    return jsonResponse({ ok: false, error: "No se puede eliminar al Owner." }, 400);
                }
                await env.DB.prepare("DELETE FROM users WHERE UPPER(id) = ?").bind(targetId).run();
                return jsonResponse({ ok: true });
            }

            // 11. Notificaciones y aprobación de cambio de contraseña (Owner)
            if (path === "/api/notifications" && method === "GET") {
                const isOwner = await verifyOwner(request, env);
                if (!isOwner) return jsonResponse({ ok: false, error: "No autorizado" }, 401);
                const { results } = await env.DB.prepare(
                    "SELECT * FROM notifications ORDER BY resolved ASC, created_at DESC"
                ).all();
                return jsonResponse({ ok: true, notifications: results });
            }

            if (path === "/api/notifications/approve-reset" && method === "POST") {
                const isOwner = await verifyOwner(request, env);
                if (!isOwner) return jsonResponse({ ok: false, error: "No autorizado" }, 401);
                const body = await request.json();
                await env.DB.prepare(
                    "UPDATE users SET password_hash = '', reset_requested = 1 WHERE UPPER(id) = ?"
                ).bind((body.userId || "").toUpperCase()).run();

                if (body.notificationId) {
                    await env.DB.prepare(
                        "UPDATE notifications SET resolved = 1 WHERE id = ?"
                    ).bind(body.notificationId).run();
                }
                return jsonResponse({ ok: true });
            }

            // 12. Plataformas (inician en 0, creadas/actualizadas solo por el Owner)
            if (path === "/api/platforms" && method === "GET") {
                const { results } = await env.DB.prepare(
                    "SELECT * FROM platforms ORDER BY created_at DESC"
                ).all();
                return jsonResponse({ ok: true, platforms: results });
            }

            if (path === "/api/platforms" && method === "POST") {
                const isOwner = await verifyOwner(request, env);
                if (!isOwner) return jsonResponse({ ok: false, error: "No autorizado" }, 401);
                const body = await request.json();
                const id = "PLT-" + Date.now();
                const now = new Date().toISOString();
                await env.DB.prepare(
                    "INSERT INTO platforms (id, name, description, url, status, version, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
                ).bind(
                    id,
                    (body.name || "").trim(),
                    (body.description || "").trim(),
                    (body.url || "").trim(),
                    (body.status || "TRABAJANDO EN ELLA").trim(),
                    (body.version || "v1.0.0").trim(),
                    now
                ).run();
                return jsonResponse({ ok: true });
            }

            if (path.startsWith("/api/platforms/") && method === "PATCH") {
                const isOwner = await verifyOwner(request, env);
                if (!isOwner) return jsonResponse({ ok: false, error: "No autorizado" }, 401);
                const id = decodeURIComponent(path.replace("/api/platforms/", ""));
                const body = await request.json();
                await env.DB.prepare(
                    "UPDATE platforms SET status = COALESCE(?, status), version = COALESCE(?, version), url = COALESCE(?, url) WHERE id = ?"
                ).bind(body.status || null, body.version || null, body.url ?? null, id).run();
                return jsonResponse({ ok: true });
            }

            if (path.startsWith("/api/platforms/") && method === "DELETE") {
                const isOwner = await verifyOwner(request, env);
                if (!isOwner) return jsonResponse({ ok: false, error: "No autorizado" }, 401);
                const id = decodeURIComponent(path.replace("/api/platforms/", ""));
                await env.DB.prepare("DELETE FROM platforms WHERE id = ?").bind(id).run();
                return jsonResponse({ ok: true });
            }

            // 13. Anuncios y comentarios
            if (path === "/api/announcements" && method === "GET") {
                const { results: announcements } = await env.DB.prepare(
                    "SELECT * FROM announcements ORDER BY created_at DESC"
                ).all();
                const { results: comments } = await env.DB.prepare(
                    "SELECT * FROM announcement_comments ORDER BY created_at ASC"
                ).all();

                const grouped = announcements.map(a => ({
                    ...a,
                    comments: comments.filter(c => c.announcement_id === a.id)
                }));
                return jsonResponse({ ok: true, announcements: grouped });
            }

            if (path === "/api/announcements" && method === "POST") {
                const isOwner = await verifyOwner(request, env);
                if (!isOwner) return jsonResponse({ ok: false, error: "No autorizado" }, 401);
                const body = await request.json();
                const id = "ANN-" + Date.now();
                const now = new Date().toISOString();
                await env.DB.prepare(
                    "INSERT INTO announcements (id, title, body, author, created_at) VALUES (?, ?, ?, 'OWNER', ?)"
                ).bind(id, (body.title || "").trim(), (body.body || "").trim(), now).run();
                return jsonResponse({ ok: true });
            }

            if (path.startsWith("/api/announcements/") && path.endsWith("/comments") && method === "POST") {
                const annId = decodeURIComponent(path.replace("/api/announcements/", "").replace("/comments", ""));
                const body = await request.json();
                const id = "CMT-" + Date.now();
                const now = new Date().toISOString();
                await env.DB.prepare(
                    "INSERT INTO announcement_comments (id, announcement_id, user_id, user_name, comment, created_at) VALUES (?, ?, ?, ?, ?, ?)"
                ).bind(id, annId, body.userId || "MEMBER", body.userName || "Miembro", (body.comment || "").trim(), now).run();
                return jsonResponse({ ok: true });
            }

            if (path.startsWith("/api/announcements/") && method === "DELETE") {
                const isOwner = await verifyOwner(request, env);
                if (!isOwner) return jsonResponse({ ok: false, error: "No autorizado" }, 401);
                const id = decodeURIComponent(path.replace("/api/announcements/", ""));
                await env.DB.prepare("DELETE FROM announcement_comments WHERE announcement_id = ?").bind(id).run();
                await env.DB.prepare("DELETE FROM announcements WHERE id = ?").bind(id).run();
                return jsonResponse({ ok: true });
            }

            // 14. Ideas vinculadas a plataformas
            if (path === "/api/ideas" && method === "GET") {
                const { results } = await env.DB.prepare(
                    "SELECT * FROM ideas ORDER BY created_at DESC"
                ).all();
                return jsonResponse({ ok: true, ideas: results });
            }

            if (path === "/api/ideas" && method === "POST") {
                const body = await request.json();
                const id = "IDEA-" + Date.now();
                const now = new Date().toISOString();
                await env.DB.prepare(
                    "INSERT INTO ideas (id, platform_id, platform_name, user_id, user_name, title, description, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDIENTE', ?)"
                ).bind(
                    id,
                    body.platformId || "",
                    body.platformName || "General",
                    body.userId || "",
                    body.userName || "Miembro",
                    (body.title || "").trim(),
                    (body.description || "").trim(),
                    now
                ).run();
                return jsonResponse({ ok: true });
            }

            if (path.startsWith("/api/ideas/") && method === "PATCH") {
                const isOwner = await verifyOwner(request, env);
                if (!isOwner) return jsonResponse({ ok: false, error: "No autorizado" }, 401);
                const id = decodeURIComponent(path.replace("/api/ideas/", ""));
                const body = await request.json();
                await env.DB.prepare("UPDATE ideas SET status = ? WHERE id = ?").bind(body.status || "REVISADA", id).run();
                return jsonResponse({ ok: true });
            }

            return jsonResponse({ ok: false, error: "Ruta no encontrada" }, 404);
        } catch (err) {
            return jsonResponse({ ok: false, error: err.message || "Error interno en Worker" }, 500);
        }
    }
};
