import React, { useState, useEffect } from 'react';
import { ScrollView, Text, Button, View, StyleSheet, TextInput, Alert } from 'react-native';
import { deriveKeyChars, deriveSessionKeys, tagUidHash } from '../crypto/deriveKeys';
import { decryptCbcPaper } from '../crypto/decrypt';
import { apiGet } from '../api/client';

let NfcManager = null;
let NfcEvents = null;
try {
    const nfc = require('react-native-nfc-manager');
    NfcManager = nfc.default || nfc;
    NfcEvents = nfc.NfcEvents;
} catch (e) {
    console.log('NFC not available:', e.message);
}

const DEFAULT_UID = "A3F2B1C4";

export default function ScanTestScreen() {
    const [inputUid, setInputUid] = useState(DEFAULT_UID);
    const [result, setResult] = useState(null);
    const [error, setError] = useState(null);
    const [loading, setLoading] = useState(false);
    const [scanning, setScanning] = useState(false);

    useEffect(() => {
        if (!NfcManager || !NfcEvents) return;

        async function initNfc() {
            try {
                await NfcManager.start();

                const isSupported = await NfcManager.isSupported();
                if (!isSupported) {
                    console.log('NFC not supported on this device');
                    return;
                }

                const isEnabled = await NfcManager.isEnabled();
                if (!isEnabled) {
                    console.log('NFC is disabled');
                    return;
                }

                // FIX: Register BEFORE setting the event listener
                await NfcManager.registerTagDiscovery();

                // Now set the listener — events will fire after registerTagDiscovery
                NfcManager.setEventListener(NfcEvents.DiscoveredTag, (tag) => {
                    let uid = '';
                    if (tag.nfcId) {
                        uid = tag.nfcId;
                    } else if (tag.id) {
                        uid = tag.id;
                    }

                    if (typeof uid === 'object' && uid !== null) {
                        uid = uid.map(b => b.toString(16).padStart(2, '0')).join('');
                    }
                    uid = uid.replace(/[:\s]/g, '').toUpperCase();

                    if (uid) {
                        setInputUid(uid);
                        setScanning(false);
                        Alert.alert('Tag Scanned', `UID: ${uid}\n\nTap "Query Database" to fetch data.`);
                    }
                });

            } catch (e) {
                console.log('NFC init error:', e.message);
            }
        }

        initNfc();

        return () => {
            NfcManager.setEventListener(NfcEvents.DiscoveredTag, null);
            NfcManager.unregisterTagDiscovery().catch(() => {});
        };
    }, []);

    async function startNfcScan() {
        if (!NfcManager) {
            setError('NFC requires a native build. Please enter UID manually.');
            return;
        }
        setScanning(true);
        setError(null);
        Alert.alert('Ready to Scan', 'Hold your phone near the NFC tag.');
    }

    async function runTest() {
        const TEST_UID = inputUid.trim();
        if (!TEST_UID) {
            setError('Please enter or scan a tag UID');
            return;
        }

        setLoading(true);
        setError(null);
        try {
            const keyChars = deriveKeyChars(TEST_UID);
            const sessionKeys = deriveSessionKeys(keyChars);
            const hash = tagUidHash(TEST_UID);

            const data = await apiGet(`/api/products?tag_uid_hash=${hash}`);

            if (data.count === 0) {
                throw new Error("No records found for this tag. Scan the tag with the RPi first.");
            }

            const decrypted = data.products.map(p => ({
                id: p.id,
                product_id: decryptCbcPaper(p.product_id_iv, p.product_id, sessionKeys),
                batch_id: decryptCbcPaper(p.batch_id_iv, p.batch_id, sessionKeys),
                mfg_date: decryptCbcPaper(p.mfg_date_iv, p.mfg_date, sessionKeys),
                tag_uid: decryptCbcPaper(p.tag_uid_iv, p.tag_uid, sessionKeys),
                expiry_date: p.expiry_date,
                nonce: p.nonce,
                tampered: p.tampered,
            }));

            const keysData = await apiGet(`/api/keys/${hash}`);
            const keysMatch = JSON.stringify(keysData.key_chars) === JSON.stringify(keyChars);

            setResult({
                localKeyChars: keyChars,
                localKeys: sessionKeys,
                uidHash: hash,
                decrypted,
                keysRouteMatch: keysMatch,
                rawCount: data.count,
            });
        } catch (e) {
            setError(e.message);
        } finally {
            setLoading(false);
        }
    }

    return (
        <ScrollView style={styles.container}>
            <Text style={styles.title}>NFC Product Reader</Text>
            <Text style={styles.sub}>Scan a tag or enter UID manually</Text>

            <Button
                title={scanning ? "Scanning... (hold tag near phone)" : "Scan NFC Tag"}
                onPress={startNfcScan}
                disabled={scanning}
            />

            <View style={styles.divider} />

            <Text style={styles.label}>Or enter UID manually:</Text>
            <TextInput
                style={styles.input}
                value={inputUid}
                onChangeText={setInputUid}
                placeholder="Enter UID"
                autoCapitalize="characters"
            />

            <Button
                title={loading ? "Loading..." : "Query Database"}
                onPress={runTest}
                disabled={loading || scanning}
            />

            {error && <Text style={styles.error}>{error}</Text>}

            {result && (
                <View style={styles.resultBox}>
                    <Text style={styles.label}>Local key_chars:</Text>
                    <Text>{JSON.stringify(result.localKeyChars)}</Text>

                    <Text style={styles.label}>Session keys:</Text>
                    <Text>{JSON.stringify(result.localKeys)}</Text>

                    <Text style={styles.label}>Tag UID hash:</Text>
                    <Text style={styles.mono}>{result.uidHash}</Text>

                    <Text style={styles.label}>Keys Match: {result.keysRouteMatch ? "YES" : "NO"}</Text>

                    <Text style={styles.label}>Records found: {result.rawCount}</Text>

                    {result.decrypted.map((p, i) => (
                        <View key={p.id} style={styles.card}>
                            <Text style={styles.cardTitle}>Record #{i + 1}</Text>
                            <Text style={styles.data}>Product ID: {p.product_id}</Text>
                            <Text style={styles.data}>Batch ID: {p.batch_id}</Text>
                            <Text style={styles.data}>Mfg Date: {p.mfg_date}</Text>
                            <Text style={styles.data}>Tag UID: {p.tag_uid}</Text>
                            <Text style={styles.data}>Expiry: {p.expiry_date}</Text>
                            <Text style={styles.data}>Tampered: {p.tampered ? "YES" : "NO"}</Text>
                        </View>
                    ))}
                </View>
            )}
        </ScrollView>
    );
}

const styles = StyleSheet.create({
    container: { flex: 1, padding: 16, backgroundColor: '#fff' },
    title: { fontSize: 24, fontWeight: 'bold', marginBottom: 4, textAlign: 'center' },
    sub: { fontSize: 14, color: '#666', marginBottom: 16, textAlign: 'center' },
    label: { fontWeight: 'bold', marginTop: 12, marginBottom: 4 },
    input: { borderWidth: 1, borderColor: '#ccc', padding: 12, marginBottom: 12, fontSize: 16, borderRadius: 8 },
    divider: { height: 20 },
    error: { color: 'red', marginTop: 12, padding: 10, backgroundColor: '#fee', borderRadius: 6 },
    resultBox: { marginTop: 16 },
    mono: { fontFamily: 'monospace', fontSize: 11, backgroundColor: '#eee', padding: 4 },
    card: { backgroundColor: '#f5f5f5', padding: 16, marginTop: 12, borderRadius: 12 },
    cardTitle: { fontWeight: 'bold', fontSize: 16, marginBottom: 8 },
    data: { fontSize: 14, marginBottom: 4 },
});