const express = require('express');
const cors = require('cors');
const crypto = require('crypto');

const app = express();
app.use(cors());
app.use(express.json());

const ok = (res, data) => res.json({ success: true, data });
const fail = (res, code, msg) => res.status(code).json({ success: false, error: msg });

// ==========================================
// HELPER: Generate Password
// ==========================================
function generateSecurePassword(options) {
    const {
        length = 16,
        uppercase = true,
        lowercase = true,
        numbers = true,
        symbols = true,
        excludeSimilar = false
    } = options;

    // Jika semua false, lempar error
    if (!uppercase && !lowercase && !numbers && !symbols) {
        throw new Error('Pilih minimal satu tipe karakter');
    }

    let chars = '';
    if (lowercase) chars += 'abcdefghijklmnopqrstuvwxyz';
    if (uppercase) chars += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    if (numbers) chars += '0123456789';
    if (symbols) chars += '!@#$%^&*()_+-=[]{}|;:,.<>?';

    if (excludeSimilar) {
        chars = chars.replace(/[il1Lo0O]/g, '');
    }

    let password = '';
    for (let i = 0; i < length; i++) {
        const idx = crypto.randomInt(0, chars.length);
        password += chars[idx];
    }
    return password;
}

// ==========================================
// ENDPOINT: PASSWORD
// ==========================================
app.get('/api/password', (req, res) => {
    const { length, uppercase, lowercase, numbers, symbols, excludeSimilar, count } = req.query;
    
    // Batasi max 10 password per request
    const numCount = Math.min(parseInt(count) || 1, 10);
    // Batasi panjang min 4, max 128
    const passLength = Math.min(Math.max(parseInt(length) || 16, 4), 128);

    try {
        const passwords = [];
        for (let i = 0; i < numCount; i++) {
            passwords.push(generateSecurePassword({
                length: passLength,
                uppercase: uppercase !== 'false',
                lowercase: lowercase !== 'false',
                numbers: numbers !== 'false',
                symbols: symbols !== 'false',
                excludeSimilar: excludeSimilar === 'true'
            }));
        }
        ok(res, { passwords, count: passwords.length, length: passLength });
    } catch (err) {
        fail(res, 400, err.message);
    }
});

// ==========================================
// ENDPOINT: PIN (Angka Saja)
// ==========================================
app.get('/api/pin', (req, res) => {
    const length = Math.min(Math.max(parseInt(req.query.length) || 6, 4), 12); // PIN 4-12 digit
    let pin = '';
    for (let i = 0; i < length; i++) {
        pin += crypto.randomInt(0, 10).toString();
    }
    ok(res, { pin, length });
});

// ==========================================
// ENDPOINT: PASSPHRASE (Kata-kata)
// ==========================================
app.get('/api/passphrase', (req, res) => {
    const { words, separator } = req.query;
    const numWords = Math.min(Math.max(parseInt(words) || 4, 2), 10);
    const sep = separator || '-';
    
    const wordList = ['apple', 'castle', 'river', 'moon', 'tiger', 'cloud', 'stone', 'wind', 'fire', 'ocean', 'star', 'light', 'dark', 'swift', 'brave', 'calm', 'dream', 'echo', 'frost', 'glow'];
    const chosen = [];
    
    for (let i = 0; i < numWords; i++) {
        const idx = crypto.randomInt(0, wordList.length);
        chosen.push(wordList[idx].charAt(0).toUpperCase() + wordList[idx].slice(1));
    }
    // Tambah angka 2 digit di akhir
    chosen.push(crypto.randomInt(10, 100).toString());
    
    ok(res, { passphrase: chosen.join(sep), words: numWords });
});

// ==========================================
// ENDPOINT: STRENGTH (Cek Kekuatan)
// ==========================================
app.get('/api/strength', (req, res) => {
    const { password } = req.query;
    if (!password) return fail(res, 400, 'Parameter password wajib diisi');

    let score = 0;
    if (password.length >= 8) score++;
    if (password.length >= 12) score++;
    if (/[A-Z]/.test(password) && /[a-z]/.test(password)) score++;
    if (/[0-9]/.test(password)) score++;
    if (/[^A-Za-z0-9]/.test(password)) score++;

    const labels = ['Sangat Lemah', 'Lemah', 'Sedang', 'Kuat', 'Sangat Kuat'];
    const colors = ['#ef4444', '#f97316', '#eab308', '#84cc16', '#22c55e']; // Tailwind colors

    ok(res, {
        score: Math.min(score, 4),
        label: labels[Math.min(score, 4)],
        color: colors[Math.min(score, 4)],
        length: password.length
    });
});

app.get('/', (req, res) => {
    res.json({
        success: true,
        name: 'Password Generator API',
        endpoints: [
            { path: '/api/password', desc: 'Generate password acak' },
            { path: '/api/pin', desc: 'Generate PIN angka' },
            { path: '/api/passphrase', desc: 'Generate passphrase kata' },
            { path: '/api/strength', desc: 'Cek kekuatan password' }
        ]
    });
});

app.use((req, res) => fail(res, 404, 'Endpoint tidak ditemukan'));

const PORT = process.env.PORT || 3000;
if (process.env.NODE_ENV !== 'production') {
    app.listen(PORT, () => console.log(`Password API on ${PORT}`));
}
module.exports = app;
