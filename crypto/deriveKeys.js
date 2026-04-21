import CryptoJS from 'crypto-js';

const SHARED_SECRET_HEX = process.env.EXPO_PUBLIC_SHARED_SECRET;

/**
 * Derives key characters from a tag UID using HMAC-SHA256.
 * Must produce identical output to Pasted_text.py:derive_key_chars()
 */
export function deriveKeyChars(tagUid) {
    // Parse the shared secret as hex
    const secret = CryptoJS.enc.Hex.parse(SHARED_SECRET_HEX);

    // HMAC-SHA256: key is secret, message is tagUid
    const hmac = CryptoJS.HmacSHA256(tagUid, secret);
    const digest = hmac.toString(); // Returns 64 hex characters

    // Take first 4 bytes (8 hex chars)
    const first4Bytes = digest.substring(0, 8);

    // Convert to raw bytes
    const bytes = [];
    for (let i = 0; i < first4Bytes.length; i += 2) {
        bytes.push(parseInt(first4Bytes.substr(i, 2), 16));
    }

    // Apply the same logic as Python: chr(32 + (b % 95))
    const keyChars = [];
    for (let i = 0; i < 4; i++) {
        const b = bytes[i];
        keyChars.push(String.fromCharCode(32 + (b % 95)));
    }

    return keyChars;
}

/**
 * Converts key characters into integer session key pairs.
 * e.g. ['A','D','Y','X'] → [1, 4, 19, 18]
 */
export function deriveSessionKeys(keyChars) {
    return keyChars.map(ch => {
        const ascii = ch.charCodeAt(0);
        const bits = ascii.toString(2).padStart(8, '0');
        const msb = parseInt(bits.slice(0, 4), 2) % 2;
        const lsb = parseInt(bits.slice(4, 8), 2);
        return msb * 10 + lsb;
    });
}

/**
 * SHA-256 of the raw tag UID — used as the lookup key for API queries.
 * Must match: hashlib.sha256(tag_uid.encode('ascii')).hexdigest()
 */
export function tagUidHash(tagUid) {
    const hash = CryptoJS.SHA256(tagUid);
    return hash.toString();
}