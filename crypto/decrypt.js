import { Buffer } from 'buffer';

function circularLeftShift(byte, n) {
    n = n % 8;
    return ((byte << n) | (byte >> (8 - n))) & 0xFF;
}

function circularRightShift(byte, n) {
    n = n % 8;
    return ((byte >> n) | (byte << (8 - n))) & 0xFF;
}

function invertBits(byte) {
    return (~byte) & 0xFF;
}

function applyKeyToBlock(blockBytes, keyPair, direction) {
    const firstDigit = Math.floor(keyPair / 10);
    const lastDigit = keyPair % 10;
    const result = Buffer.from(blockBytes);

    for (let i = firstDigit; i < result.length; i++) {
        if (lastDigit === 0 || lastDigit > 8) {
            result[i] = invertBits(result[i]);
        } else if (direction === 'left') {
            result[i] = circularLeftShift(result[i], lastDigit);
        } else {
            result[i] = circularRightShift(result[i], lastDigit);
        }
    }
    return result;
}

/**
 * Decrypts a CBC-encrypted field returned by the backend.
 *
 * @param {string} ivHex         - The IV as a hex string (e.g., "a1b2c3...")
 * @param {string} ciphertextHex - The ciphertext as a hex string
 * @param {number[]} keys        - Session keys (e.g., [1, 4, 19, 18])
 * @returns {string}             - Decrypted plaintext with padding stripped
 */
export function decryptCbcPaper(ivHex, ciphertextHex, keys) {
    const iv = Buffer.from(ivHex, 'hex');
    const ciphertext = Buffer.from(ciphertextHex, 'hex');

    const mid = Math.ceil(keys.length / 2);
    const k1 = keys.slice(0, mid);
    const k2 = keys.slice(mid);

    // Split ciphertext into 10-byte blocks (paper's block size)
    const blocks = [];
    for (let i = 0; i < ciphertext.length; i += 10) {
        blocks.push(ciphertext.slice(i, i + 10));
    }

    // CBC decryption:
    // For each block: (1) undo K2 with LEFT shift, (2) undo K1 with RIGHT shift, (3) XOR with prev
    let prev = iv;
    const decryptedBlocks = blocks.map(block => {
        let b = Buffer.from(block);

        // Reverse K2 with LEFT shift (undoes the right shift applied during encryption)
        for (let i = k2.length - 1; i >= 0; i--) {
            b = applyKeyToBlock(b, k2[i], 'left');
        }
        // Reverse K1 with RIGHT shift (undoes the left shift applied during encryption)
        for (let i = k1.length - 1; i >= 0; i--) {
            b = applyKeyToBlock(b, k1[i], 'right');
        }

        // XOR with previous ciphertext block (IV for the first block)
        const xored = Buffer.alloc(10);
        for (let j = 0; j < 10; j++) {
            xored[j] = b[j] ^ prev[j];
        }
        prev = block; // slide the window: next block XORs with this ciphertext block
        return xored;
    });

    const raw = Buffer.concat(decryptedBlocks);
    // Strip underscore padding (matches Python's rstrip(b'_'))
    return raw.toString('ascii').replace(/_+$/, '');
}