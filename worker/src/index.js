export default {
    async fetch(request, env) {
        const corsHeaders = {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, Authorization"
        };

        if (request.method === "OPTIONS") {
            return new Response(null, { headers: corsHeaders });
        }

        const url = new URL(request.url);
        const path = url.pathname;

        try {
            if (request.method === "GET" && path === "/users") {
                const { results } = await env.DB.prepare(
                    "SELECT id, name, role FROM users ORDER BY created_at DESC"
                ).all();
                return jsonResponse(results, 200, corsHeaders);
            }

            if (request.method === "POST" && path === "/users") {
                if (!isAuthorized(request, env)) {
                    return jsonResponse({ error: "No autorizado" }, 401, corsHeaders);
                }

                const body = await request.json();
                const id = (body.id || "").trim().toUpperCase();
                const name = (body.name || "").trim();
                const role = (body.role || "MEMBER").trim().toUpperCase();

                if (!id || !name) {
                    return jsonResponse({ error: "Faltan id o name" }, 400, corsHeaders);
                }

                const existing = await env.DB.prepare(
                    "SELECT id FROM users WHERE id = ?"
                ).bind(id).first();

                if (existing) {
                    return jsonResponse({ error: "El ID ya existe" }, 409, corsHeaders);
                }

                await env.DB.prepare(
                    "INSERT INTO users (id, name, role) VALUES (?, ?, ?)"
                ).bind(id, name, role).run();

                return jsonResponse({ id, name, role }, 201, corsHeaders);
            }

            if (request.method === "DELETE" && path.startsWith("/users/")) {
                if (!isAuthorized(request, env)) {
                    return jsonResponse({ error: "No autorizado" }, 401, corsHeaders);
                }

                const id = decodeURIComponent(path.replace("/users/", "")).trim().toUpperCase();
                if (id === "ORX-OWNER-001") {
                    return jsonResponse({ error: "No se puede eliminar el OWNER principal" }, 400, corsHeaders);
                }

                await env.DB.prepare("DELETE FROM users WHERE id = ?").bind(id).run();
                return jsonResponse({ deleted: id }, 200, corsHeaders);
            }

            return jsonResponse({ error: "Ruta no encontrada" }, 404, corsHeaders);
        } catch (err) {
            return jsonResponse({ error: err.message }, 500, corsHeaders);
        }
    }
};

function isAuthorized(request, env) {
    const auth = request.headers.get("Authorization") || "";
    const token = auth.replace(/^Bearer\s+/i, "").trim();
    const expected = env.OWNER_SECRET_KEY || "ORYONX2026";
    return token.length > 0 && token === expected;
}

function jsonResponse(data, status, headers) {
    return new Response(JSON.stringify(data), {
        status,
        headers: {
            "Content-Type": "application/json",
            ...headers
        }
    });
}
