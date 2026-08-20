import express from 'express';
import cors from 'cors';
import mongoose from 'mongoose';

import scanHeaders from "./scanners/headerScanner.js";
import scanPorts from "./scanners/portScanner.js";
import scanXSS from "./scanners/xssScanner.js";
import scanSQL from "./scanners/sqlScanner.js";
import scanMalware from "./scanners/malwareScanner.js";

const app = express();
const PORT = 5000;

app.use(cors());
app.use(express.json());

// 1. MongoDB Connection
const MONGO_URI = 'mongodb://127.0.0.1:27017/supershield';

mongoose.connect(MONGO_URI)
    .then(() => console.log('Connected to MongoDB (SuperShield Database)'))
    .catch(err => console.error('MongoDB Connection Error:', err.message));

// 2. User Schema & Model
const userSchema = new mongoose.Schema({
    userId: Number,
    name: String,
    email: String,
    pass: String
});

const User = mongoose.model('User', userSchema);

// 3. Seed Database (Populate if empty)
const seedDB = async () => {
    const count = await User.countDocuments();
    if (count === 0) {
        await User.insertMany([
            { userId: 1, name: 'Admin', email: 'admin@supershield.com', pass: '$2b$10$K9f_SECURE_HASH' },
            { userId: 2, name: 'John Doe', email: 'john@example.com', pass: '$2b$10$R2x_SECRET_PASS' },
            { userId: 3, name: 'Jane Smith', email: 'jane@example.com', pass: '$2b$10$Y1z_MY_PASSWORD' }
        ]);
        console.log('database added.');
    }
};
seedDB();

// --- SECURITY ENDPOINTS ---

// 1. XSS Endpoint
app.post('/api/security/xss', (req, res) => {
    const { payload, isSecured } = req.body;

    if (isSecured) {
        // SECURE: HTML Encoding
        const sanitized = payload
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#039;");

        return res.json({
            output: sanitized,
            status: 'neutralized',
            log: 'Server-side sanitization applied. XSS payload neutralized.'
        });
    } else {
        // VULNERABLE: Direct Reflection
        return res.json({
            output: payload,
            status: 'executed',
            log: payload.includes('<script>') ? 'ALERT: XSS Payload reflection detected!' : 'Data reflected without sanitization.'
        });
    }
});

// 2. NoSQL/SQL Injection Endpoint (Simulating injection logic on MongoDB)
app.post('/api/security/sql', async (req, res) => {
    const { query, isSecured } = req.body;

    try {
        if (isSecured) {
            // SECURE: Parameterized logic (Ensuring input is just a number)
            const id = parseInt(query);
            const user = await User.findOne({ userId: id });

            return res.json({
                output: user ? `Result: [User: ${user.name}, Email: ${user.email}]` : 'Result: [No user found]',
                status: 'secured',
                log: 'Query strictly typed. NoSQL/SQL injection blocked.'
            });
        } else {
            // VULNERABLE: Logic that allows "Injection" 
            // In MongoDB, a classic injection is passing an object like { $ne: null }
            // Here we simulate the logic: if query contains 'OR', we leak all.
            if (query.includes("' OR '1'='1") || query.includes("$ne")) {
                const allUsers = await User.find({});
                return res.json({
                    output: allUsers.map(u => `[User: ${u.name}, Pass: ${u.pass}]`).join(', '),
                    status: 'injected',
                    log: 'CRITICAL: NoSQL/SQL Injection successful. Data leaked from MongoDB!'
                });
            } else {
                const user = await User.findOne({ userId: query });
                return res.json({
                    output: user ? `Result: [User: ${user.name}]` : 'Result: [No user found]',
                    status: 'vulnerable',
                    log: `Executing raw search on MongoDB: { userId: "${query}" }`
                });
            }
        }
    } catch (err) {
        res.status(500).json({ error: 'Database query failed', details: err.message });
    }
});

// 3. Full Audit Endpoint
app.post('/api/security/audit', async (req, res) => {
    const { url, host } = req.body;
    
    try {
        const headers = await scanHeaders(url);
        const ports = await scanPorts(host);
        const xss = await scanXSS(url);
        const sql = await scanSQL(url);

        res.json({
            headers,
            openPorts: ports,
            xss,
            sql
        });
    } catch (err) {
        res.status(500).json({ error: 'Audit failed', details: err.message });
    }
});

// 4. Malware Check Endpoint
app.post('/api/security/malware-check', async (req, res) => {
    const { link } = req.body;
    try {
        const result = await scanMalware(link);
        res.json(result);
    } catch (err) {
        res.status(500).json({ error: 'Malware scan failed' });
    }
});

app.listen(PORT, () => {
    console.log(` SuperShield Backend running at http://localhost:${PORT}`);
});
