const crypto = require('node:crypto');
const express = require('express');

const SESSION = '__Host-kirra-session';
const PENDING = '__Host-kirra-signin';
const TTL = 5 * 60 * 1000;
const cookieOptions = { httpOnly: true, secure: true, sameSite: 'strict', path: '/' };
const digest = value => crypto.createHash('sha256').update(value).digest('hex');
const random = () => crypto.randomBytes(32).toString('hex');

function readCookie(headers, name) {
    const item = (headers.cookie || '').split(';').map(part => part.trim())
        .find(part => part.startsWith(name + '='));
    const value = item?.slice(name.length + 1);
    return value && /^[a-f0-9]{64}$/.test(value) ? value : null;
}

function expectedOrigin(headers) {
    return 'https://' + headers.host;
}

module.exports = function browserSession(app, getPool, finishLogin, revokeSockets) {
    const exchanges = new Map();
    const challenges = new Map();
    const bindings = new WeakMap();
    const accept = (req, res, next) => {
        if (req.headers.origin !== expectedOrigin(req.headers)) return res.sendStatus(403);
        next();
    };
    const sweep = setInterval(() => {
        const now = Date.now();
        for (const [key, pending] of exchanges) if (pending.until <= now) exchanges.delete(key);
        for (const [key, pending] of challenges) if (pending.until <= now) challenges.delete(key);
    }, TTL);
    sweep.unref();

    app.post('/session/attach', accept, express.json({ limit: '1kb' }), async (req, res) => {
        const key = req.body?.challenge;
        const entry = challenges.get(key);
        if (!entry || entry.until <= Date.now() || !entry.socket.connected || entry.origin && entry.origin !== req.headers.origin) {
            return res.sendStatus(409);
        }
        challenges.delete(key);
        const binding = readCookie(req.headers, PENDING) || random();
        bindings.set(entry.socket, digest(binding));
        if (!readCookie(req.headers, PENDING)) res.cookie(PENDING, binding, cookieOptions);

        const token = readCookie(req.headers, SESSION);
        if (!token || entry.socket.userId) return res.sendStatus(204);
        try {
            const result = await getPool().query(
                `SELECT u.* FROM login_tokens t JOIN users u ON u.id=t.user_id
                 WHERE t.token_hash=$1 AND t.created_at > NOW() - INTERVAL '90 days'
                   AND u.banned_at IS NULL AND u.deleted_at IS NULL`, [digest(token)]);
            if (!result.rows.length || !entry.socket.connected) return res.sendStatus(204);
            const restored = await finishLogin(entry.socket, result.rows[0], { existingToken: token });
            res.sendStatus(restored ? 200 : 204);
        } catch { res.sendStatus(503); }
    });

    app.post('/session/commit', accept, async (req, res) => {
        const binding = readCookie(req.headers, PENDING);
        if (!binding) return res.sendStatus(409);
        const key = digest(binding);
        const pending = exchanges.get(key);
        if (!pending || pending.until <= Date.now()) return res.sendStatus(409);
        exchanges.delete(key);
        try {
            const pool = getPool();
            const check = await pool.query('SELECT 1 FROM login_tokens WHERE token_hash=$1', [digest(pending.token)]);
            if (!check.rowCount) return res.sendStatus(409);
            const previous = readCookie(req.headers, SESSION);
            if (previous && previous !== pending.token) {
                const hash = digest(previous);
                const removed = await pool.query('DELETE FROM login_tokens WHERE token_hash=$1 RETURNING user_id', [hash]);
                if (removed.rowCount) revokeSockets(removed.rows[0].user_id, candidate => candidate === hash);
            }
            res.cookie(SESSION, pending.token, cookieOptions);
            res.clearCookie(PENDING, cookieOptions);
            res.sendStatus(204);
        } catch { res.sendStatus(503); }
    });

    app.post('/session/end', accept, async (req, res) => {
        const token = readCookie(req.headers, SESSION);
        const binding = readCookie(req.headers, PENDING);
        try {
            if (token) {
                const hash = digest(token);
                const gone = await getPool().query('DELETE FROM login_tokens WHERE token_hash=$1 RETURNING user_id', [hash]);
                if (gone.rowCount) revokeSockets(gone.rows[0].user_id, candidate => candidate === hash);
            }
        } catch { return res.sendStatus(503); }
        if (binding) exchanges.delete(digest(binding));
        res.clearCookie(SESSION, cookieOptions);
        res.clearCookie(PENDING, cookieOptions);
        res.sendStatus(204);
    });

    return {
        queueCookie(socket, token) {
            const binding = bindings.get(socket);
            if (binding) exchanges.set(binding, { token, until: Date.now() + TTL });
        },
        challenge(socket, reply) {
            if (typeof reply !== 'function') return;
            if (socket.browserChallenge) challenges.delete(socket.browserChallenge);
            const challenge = random();
            socket.browserChallenge = challenge;
            challenges.set(challenge, { socket, origin: socket.handshake.headers.origin, until: Date.now() + 30000 });
            reply(challenge);
        }
    };
};
