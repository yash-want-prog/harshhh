import CryptoJS from 'crypto-js';

const SHARED_SECRET_HEX = process.env.EXPO_PUBLIC_SHARED_SECRET;
const BASE_URL = process.env.EXPO_PUBLIC_BACKEND_URL;

// Produces the same output as Python's sort_keys=True, separators=(',',':')
function canonicalJson(obj) {
    if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
        return JSON.stringify(obj);
    }
    const sorted = Object.keys(obj).sort().reduce((acc, k) => {
        acc[k] = obj[k];
        return acc;
    }, {});
    // Note: JSON.stringify with no replacer/space produces no spaces — matches Python separators=(',',':')
    return JSON.stringify(sorted);
}

function signRequest(body = {}) {
    const ts = String(Math.floor(Date.now() / 1000));
    const payload = ts + canonicalJson(body);
    const secret = CryptoJS.enc.Hex.parse(SHARED_SECRET_HEX);
    const hmac = CryptoJS.HmacSHA256(payload, secret);
    const sig = hmac.toString();
    return { ts, sig };
}

export async function apiGet(path) {
    const { ts, sig } = signRequest({}); // empty body for GET
    const res = await fetch(`${BASE_URL}${path}`, {
        method: 'GET',
        headers: {
            'X-Timestamp': ts,
            'X-Signature': sig,
        },
    });
    if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(`API ${res.status}: ${err.error || res.statusText}`);
    }
    return res.json();
}

export async function apiPost(path, body) {
    const { ts, sig } = signRequest(body);
    const res = await fetch(`${BASE_URL}${path}`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-Timestamp': ts,
            'X-Signature': sig,
        },
        body: JSON.stringify(body),
    });
    if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(`API ${res.status}: ${err.error || res.statusText}`);
    }
    return res.json();
}