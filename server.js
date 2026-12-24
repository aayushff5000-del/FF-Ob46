const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = 3000;
const ROOT = __dirname;
const DB = path.join(ROOT, "data", "users.json");

const sessions = new Map();

if (!fs.existsSync(path.dirname(DB))) {
    fs.mkdirSync(path.dirname(DB), { recursive: true });
}
if (!fs.existsSync(DB)) {
    fs.writeFileSync(DB, "{}");
}

function readUsers() {
    return JSON.parse(fs.readFileSync(DB, "utf8"));
}

function saveUsers(users) {
    fs.writeFileSync(DB, JSON.stringify(users, null, 2));
}

function json(res, status, data) {
    res.writeHead(status, {
        "Content-Type": "application/json",
        "Cache-Control": "no-store"
    });
    res.end(JSON.stringify(data));
}

function readBody(req) {
    return new Promise((resolve, reject) => {
        let body = "";

        req.on("data", chunk => {
            body += chunk;

            if (body.length > 10000) {
                reject(new Error("Request too large"));
                req.destroy();
            }
        });

        req.on("end", () => {
            try {
                resolve(JSON.parse(body || "{}"));
            } catch {
                reject(new Error("Invalid JSON"));
            }
        });

        req.on("error", reject);
    });
}

function makeHash(password, salt) {
    return crypto.scryptSync(password, salt, 64).toString("hex");
}

function getSession(req) {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ")
        ? header.slice(7)
        : "";

    return sessions.get(token);
}

const server = http.createServer(async (req, res) => {
    const pathname = new URL(
        req.url, "http://localhost"
    ).pathname;

    // PLAYER REGISTRATION
    if (pathname === "/api/register" && req.method === "POST") {
        try {
            const body = await readBody(req);

            const username = String(body.username || "").trim();
            const email = String(body.email || "").trim();
            const password = String(body.password || "");

            if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) {
                return json(res, 400, {
                    error: "Username must be 3-20 letters, numbers or underscores."
                });
            }

            if (password.length < 8 || password.length > 128) {
                return json(res, 400, {
                    error: "Password must be 8-128 characters."
                });
            }

            if (email.length > 120 ||
                !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
                return json(res, 400, {
                    error: "Enter a valid test email."
                });
            }

            const users = readUsers();
            const key = username.toLowerCase();

            if (Object.hasOwn(users, key)) {
                return json(res, 409, {
                    error: "Username already exists."
                });
            }

            const salt = crypto.randomBytes(16).toString("hex");

            users[key] = {
                username,
                email,
                salt,
                passwordHash: makeHash(password, salt),
                createdAt: new Date().toISOString()
            };

            saveUsers(users);

            return json(res, 201, {
                success: true,
                message: "Account created. Please login."
            });

        } catch (error) {
            return json(res, 400, {
                error: error.message
            });
        }
    }

    // PLAYER LOGIN
    if (pathname === "/api/login" && req.method === "POST") {
        try {
            const body = await readBody(req);

            const username = String(body.username || "").trim();
            const password = String(body.password || "");

            const users = readUsers();
            const key = username.toLowerCase();
            const user = users[key];

            if (!user || typeof user.passwordHash !== "string") {
                return json(res, 401, {
                    error: "Invalid username or password."
                });
            }

            const hash = makeHash(password, user.salt);

            const a = Buffer.from(hash, "hex");
            const b = Buffer.from(user.passwordHash, "hex");

            if (a.length !== b.length ||
                !crypto.timingSafeEqual(a, b)) {
                return json(res, 401, {
                    error: "Invalid username or password."
                });
            }

            const token = crypto.randomBytes(32).toString("hex");

            sessions.set(token, {
                username: user.username
            });

            return json(res, 200, {
                success: true,
                token,
                username: user.username
            });

        } catch (error) {
            return json(res, 400, {
                error: error.message
            });
        }
    }

    // CHECK LOGIN
    if (pathname === "/api/me" && req.method === "GET") {
        const session = getSession(req);

        if (!session) {
            return json(res, 401, {
                error: "Not logged in."
            });
        }

        return json(res, 200, {
            username: session.username
        });
    }

    // LOGOUT
    if (pathname === "/api/logout" && req.method === "POST") {
        const header = req.headers.authorization || "";
        const token = header.startsWith("Bearer ")
            ? header.slice(7)
            : "";

        sessions.delete(token);

        return json(res, 200, {
            success: true
        });
    }

    // GAME CONFIG
    if (pathname === "/api/config") {
        return json(res, 200, {
            name: "AAYUSH OB46",
            version: "OB46-inspired",
            status: "ONLINE"
        });
    }

    // STATIC FILES
    let base = path.join(ROOT, "public");
    let requested = pathname;

    if (pathname === "/admin" || pathname === "/admin/") {
        base = path.join(ROOT, "admin");
        requested = "/index.html";
    } else if (pathname === "/") {
        requested = "/index.html";
    }

    let file;

    try {
        file = path.resolve(base, "." + decodeURIComponent(requested));
    } catch {
        res.writeHead(400);
        return res.end("Bad request");
    }

    if (!file.startsWith(base + path.sep)) {
        res.writeHead(403);
        return res.end("Forbidden");
    }

    fs.readFile(file, (err, content) => {
        if (err) {
            res.writeHead(404);
            return res.end("Page not found");
        }

        const types = {
            ".html": "text/html",
            ".css": "text/css",
            ".js": "text/javascript",
            ".json": "application/json"
        };

        res.writeHead(200, {
            "Content-Type":
                types[path.extname(file)] || "text/plain"
        });

        res.end(content);
    });
});

server.listen(PORT, "127.0.0.1", () => {
    console.log("AAYUSH OB46 SERVER ONLINE");
    console.log("http://127.0.0.1:" + PORT);
});