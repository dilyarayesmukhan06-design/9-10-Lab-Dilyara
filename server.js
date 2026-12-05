
require("dotenv").config();

const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const sqlite3 = require("sqlite3").verbose();
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3001;
const SECRET = process.env.JWT_SECRET;

if (!SECRET || SECRET.length < 32) {
    throw new Error("JWT_SECRET кемінде 32 таңба болуы керек");
}

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

const db = new sqlite3.Database(
    path.join(__dirname, "users.db")
);

function run(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.run(sql, params, function (err) {
            if (err) reject(err);
            else resolve(this);
        });
    });
}

function get(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.get(sql, params, (err, row) => {
            if (err) reject(err);
            else resolve(row);
        });
    });
}

function all(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.all(sql, params, (err, rows) => {
            if (err) reject(err);
            else resolve(rows);
        });
    });
}

const route = fn => (req, res, next) =>
    Promise.resolve(fn(req, res, next)).catch(next);


// 1. ДЕРЕКТЕР БАЗАСЫ

async function initDatabase() {
    await run(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'customer',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    `);

    await run(`
        CREATE TABLE IF NOT EXISTS login_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT,
            role TEXT,
            status TEXT,
            login_time TEXT DEFAULT CURRENT_TIMESTAMP
        )
    `);

    await run(`
        CREATE TABLE IF NOT EXISTS resources (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    `);

    const email = process.env.ADMIN_EMAIL;
    const password = process.env.ADMIN_PASSWORD;

    if (!email || !password) {
        throw new Error("Admin деректерін .env файлына енгізіңіз");
    }

    const admin = await get(
        "SELECT * FROM users WHERE email = ?",
        [email.toLowerCase()]
    );

    if (!admin) {
        const hash = await bcrypt.hash(password, 10);

        await run(`
            INSERT INTO users
            (name, email, password, role)
            VALUES (?, ?, ?, ?)
        `, ["Administrator", email.toLowerCase(), hash, "admin"]);

        console.log("Admin аккаунты жасалды");
    } else if (admin.role !== "admin") {
        throw new Error("Admin email басқа аккаунтқа тиесілі");
    }
}


// 2. REGISTRATION

app.post("/api/register", route(async (req, res) => {
    let { name, email, password, role } = req.body;

    if (
        typeof name !== "string" ||
        typeof email !== "string" ||
        typeof password !== "string" ||
        !name.trim() ||
        !email.trim() ||
        !password
    ) {
        return res.status(400).json({
            message: "Барлық өрістерді толтырыңыз"
        });
    }

    name = name.trim();
    email = email.trim().toLowerCase();

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    if (!emailRegex.test(email)) {
        return res.status(400).json({
            message: "Email форматы дұрыс емес"
        });
    }

    if (
        password.length < 8 ||
        !/[A-Z]/.test(password) ||
        !/[a-z]/.test(password) ||
        !/[0-9]/.test(password) ||
        Buffer.byteLength(password, "utf8") > 72
    ) {
        return res.status(400).json({
            message: "Пароль: кемінде 8 таңба, бас әріп, кіші әріп, сан және 72 байттан аспауы керек"
        });
    }

    if (role !== undefined && role !== "customer") {
        return res.status(403).json({
            message: "Admin рөлін өзіңіз таңдай алмайсыз"
        });
    }

    const existing = await get(
        "SELECT id FROM users WHERE email = ?",
        [email]
    );

    if (existing) {
        return res.status(400).json({
            message: "Бұл email бұрын тіркелген"
        });
    }

    const hash = await bcrypt.hash(password, 10);

    let result;

    try {
        result = await run(`
            INSERT INTO users
            (name, email, password, role)
            VALUES (?, ?, ?, ?)
        `, [name, email, hash, "customer"]);
    } catch (err) {
        if (err.code === "SQLITE_CONSTRAINT") {
            return res.status(400).json({
                message: "Бұл email бұрын тіркелген"
            });
        }
        throw err;
    }

    const user = await get(`
        SELECT id, name, email, role, created_at
        FROM users WHERE id = ?
    `, [result.lastID]);

    res.status(201).json({
        message: "Тіркелу сәтті орындалды",
        user
    });
}));


// 3. LOGIN — АУТЕНТИФИКАЦИЯ

app.post("/api/login", route(async (req, res) => {
    let { email, password } = req.body;

    if (
        typeof email !== "string" ||
        typeof password !== "string" ||
        !email || !password
    ) {
        return res.status(400).json({
            message: "Email және пароль енгізіңіз"
        });
    }

    email = email.trim().toLowerCase();

    const user = await get(
        "SELECT * FROM users WHERE email = ?",
        [email]
    );

    const valid = user &&
        Buffer.byteLength(password, "utf8") <= 72 &&
        await bcrypt.compare(password, user.password);

    if (!valid) {
        await run(`
            INSERT INTO login_history
            (email, role, status)
            VALUES (?, ?, ?)
        `, [email, user ? user.role : null, "Failed"]);

        return res.status(401).json({
            message: "Email немесе пароль қате"
        });
    }

    const token = jwt.sign(
        {
            id: user.id,
            email: user.email,
            role: user.role
        },
        SECRET,
        {
            algorithm: "HS256",
            expiresIn: "1h"
        }
    );

    await run(`
        INSERT INTO login_history
        (email, role, status)
        VALUES (?, ?, ?)
    `, [email, user.role, "Success"]);

    res.status(200).json({
        message: "Аутентификация сәтті орындалды",
        token,
        user: {
            id: user.id,
            name: user.name,
            email: user.email,
            role: user.role
        }
    });
}));


// 4. AUTHENTICATION MIDDLEWARE

const authenticate = route(async (req, res, next) => {
    const header = req.headers.authorization;

    if (!header || !/^Bearer \S+$/.test(header)) {
        return res.status(401).json({
            message: "JWT токені жоқ"
        });
    }

    const token = header.split(" ")[1];

    let decoded;

    try {
        decoded = jwt.verify(token, SECRET, {
            algorithms: ["HS256"]
        });
    } catch (err) {
        return res.status(401).json({
            message: "JWT токені жарамсыз немесе мерзімі өткен"
        });
    }

    const user = await get(`
        SELECT id, name, email, role, created_at
        FROM users WHERE id = ?
    `, [decoded.id]);

    if (!user) {
        return res.status(401).json({
            message: "Пайдаланушы табылмады"
        });
    }

    req.user = user;
    next();
});


// 5. AUTHORIZATION MIDDLEWARE

function authorize(...roles) {
    return (req, res, next) => {
        if (!roles.includes(req.user.role)) {
            return res.status(403).json({
                message: "Қолжетімділікке рұқсат жоқ"
            });
        }

        next();
    };
}


// 6. PROFILE

app.get("/api/profile", authenticate, (req, res) => {
    res.status(200).json({
        message: "Профиль сәтті ашылды",
        user: req.user
    });
});


// 7. РЕСУРСТАРДЫ ҚАРАУ

const resourcePaths = [
    "/api/resources",
    "/api/ресурс",
    "/api/ресур"
];

const resourceIdPaths = resourcePaths.map(
    p => p + "/:id"
);

app.get(resourcePaths, route(async (req, res) => {
    const resources = await all(
        "SELECT * FROM resources ORDER BY id DESC"
    );

    res.status(200).json(resources);
}));


// 8. РЕСУРС ҚОСУ — ADMIN

app.post(
    resourcePaths,
    authenticate,
    authorize("admin"),
    route(async (req, res) => {
        const { name, description } = req.body;

        if (typeof name !== "string" || !name.trim()) {
            return res.status(400).json({
                message: "Ресурс атауын енгізіңіз"
            });
        }

        const result = await run(`
            INSERT INTO resources (name, description)
            VALUES (?, ?)
        `, [name.trim(), String(description || "")]);

        res.status(201).json({
            message: "Ресурс қосылды",
            id: result.lastID
        });
    })
);


// 9. РЕСУРСТЫ ӨЗГЕРТУ — ADMIN

app.put(
    resourceIdPaths,
    authenticate,
    authorize("admin"),
    route(async (req, res) => {
        const { name, description } = req.body;

        if (typeof name !== "string" || !name.trim()) {
            return res.status(400).json({
                message: "Ресурс атауын енгізіңіз"
            });
        }

        const result = await run(`
            UPDATE resources
            SET name = ?, description = ?
            WHERE id = ?
        `, [name.trim(), String(description || ""), req.params.id]);

        if (!result.changes) {
            return res.status(404).json({
                message: "Ресурс табылмады"
            });
        }

        res.status(200).json({
            message: "Ресурс өзгертілді"
        });
    })
);


// 10. РЕСУРСТЫ ЖОЮ — ADMIN

app.delete(
    resourceIdPaths,
    authenticate,
    authorize("admin"),
    route(async (req, res) => {
        const result = await run(
            "DELETE FROM resources WHERE id = ?",
            [req.params.id]
        );

        if (!result.changes) {
            return res.status(404).json({
                message: "Ресурс табылмады"
            });
        }

        res.status(200).json({
            message: "Ресурс жойылды"
        });
    })
);


// 11. ТІРКЕЛГЕН ПАЙДАЛАНУШЫЛАР

app.get(
    "/api/users",
    authenticate,
    authorize("admin"),
    route(async (req, res) => {
        const users = await all(`
            SELECT id, name, email, role, created_at
            FROM users ORDER BY id DESC
        `);

        res.json(users);
    })
);


// 12. КІРУ ТАРИХЫ

app.get(
    "/api/history",
    authenticate,
    authorize("admin"),
    route(async (req, res) => {
        const history = await all(`
            SELECT * FROM login_history
            ORDER BY id DESC
        `);

        res.json(history);
    })
);


app.use((err, req, res, next) => {
    console.error(err.message);

    res.status(err.status === 400 ? 400 : 500).json({
        message: err.status === 400
            ? "JSON форматы дұрыс емес"
            : "Сервер қатесі"
    });
});


// 13. СЕРВЕРДІ ІСКЕ ҚОСУ

initDatabase()
    .then(() => {
        app.listen(PORT, "127.0.0.1", () => {
            console.log(`Server: http://localhost:${PORT}`);
        });
    })
    .catch(console.error);
