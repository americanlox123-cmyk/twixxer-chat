const crypto = require('node:crypto');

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

function sameOriginSocket(headers) {
    return (!headers.origin || headers.origin === expectedOrigin(headers))
        && (!headers['sec-fetch-site'] || headers['sec-fetch-site'] === 'same-origin');
}

module.exports = function browserSession(app, getPool, finishLogin, revokeSockets) {
    const exchanges = new Map();
    const accept = (req, res, next) => {
        if (req.headers.origin !== expectedOrigin(req.headers)) return res.sendStatus(403);
        next();
    };
    const sweep = setInterval(() => {
        const now = Date.now();
        for (const [key, pending] of exchanges) if (pending.until <= now) exchanges.delete(key);
    }, TTL);
    sweep.unref();

    app.post('/session/prepare', accept, (req, res) => {
        if (!readCookie(req.headers, PENDING)) {
            res.cookie(PENDING, random(), { ...cookieOptions, maxAge: TTL });
        }
        res.sendStatus(204);
    });

    app.post('/session/commit', accept, async (req, res) => {
        const binding = readCookie(req.headers, PENDING);
        if (!binding) return res.sendStatus(204);
        const key = digest(binding);
        const pending = exchanges.get(key);
        if (!pending || pending.until <= Date.now()) return res.sendStatus(204);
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
            if (!sameOriginSocket(socket.handshake.headers)) return;
            const binding = readCookie(socket.handshake.headers, PENDING);
            if (binding) exchanges.set(digest(binding), { token, until: Date.now() + TTL });
        },
        async resume(socket, reply) {
            if (typeof reply !== 'function') return;
            if (socket.userId || socket.resuming) return reply(Boolean(socket.userId));
            const headers = socket.handshake.headers;
            const token = readCookie(headers, SESSION);
            if (!token || !sameOriginSocket(headers)) return reply(false);
            socket.resuming = true;
            try {
                const result = await getPool().query(
                    `SELECT u.* FROM login_tokens t JOIN users u ON u.id=t.user_id
                     WHERE t.token_hash=$1 AND t.created_at > NOW() - INTERVAL '90 days'
                       AND u.banned_at IS NULL AND u.deleted_at IS NULL`, [digest(token)]);
                if (!result.rows.length || !socket.connected) return reply(false);
                reply(Boolean(await finishLogin(socket, result.rows[0], { existingToken: token })));
            } catch { reply(false); }
            finally { socket.resuming = false; }
        }
    };
};
