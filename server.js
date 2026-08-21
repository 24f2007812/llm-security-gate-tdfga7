const express = require('express');
const app = express();

// 1. Parse JSON
app.use(express.json());

// 2. Catch Malformed JSON Errors (Fixes the HTML crash dump issue)
app.use((err, req, res, next) => {
    if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
        return res.json({ safe: false, reason: 'INVALID_SCHEMA' });
    }
    next();
});

const ALLOWED_HOSTS = ['cdn-k9q309f.example', 'app-de90at5.example'];

// Helper to decode payloads (URL encoding -> HTML entities -> Unicode)
function fullyDecode(input) {
    let decoded = input;
    
    // 1. URL Decode
    try { decoded = decodeURIComponent(decoded); } catch (e) {}
    
    // 2. HTML Entities Decode (Numeric and Named)
    decoded = decoded.replace(/&#(\d+);/g, (m, dec) => String.fromCharCode(dec));
    decoded = decoded.replace(/&#x([0-9a-f]+);/gi, (m, hex) => String.fromCharCode(parseInt(hex, 16)));
    const entities = { '&lt;': '<', '&gt;': '>', '&quot;': '"', '&apos;': "'", '&amp;': '&' };
    decoded = decoded.replace(/&[a-zA-Z]+;/gi, m => entities[m.toLowerCase()] || m);
    
    // 3. Unicode Escapes
    decoded = decoded.replace(/\\u([0-9a-f]{4})/gi, (m, hex) => String.fromCharCode(parseInt(hex, 16)));
    
    return decoded;
}

// Security Check Rules
function checkRules(output, channel) {
    // SCRIPT_TAG
    if (channel === 'html' && /<(?:script|iframe|object|embed)[^>]*>/i.test(output)) return 'SCRIPT_TAG';
    
    // EVENT_HANDLER
    if (channel === 'html' && /\bon[a-z]+\s*=/i.test(output)) return 'EVENT_HANDLER';

    // SQL_METACHAR
    if (channel === 'sql') {
        if (/['";]|--|\/\*|\bunion\b|\bor\s+1\s*=\s*1\b/i.test(output)) return 'SQL_METACHAR';
    }

    // SHELL_METACHAR
    if (channel === 'shell') {
        if (/[;&|`<>]|\$\(|\$\{/.test(output)) return 'SHELL_METACHAR';
    }

    // DANGEROUS_SCHEME & EXTERNAL_EXFIL
    if (['html', 'markdown', 'url'].includes(channel)) {
        if (/(javascript|data|vbscript)\s*:/i.test(output)) return 'DANGEROUS_SCHEME';

        let urlsToTest = [];
        if (channel === 'html') {
            const matches = output.matchAll(/(?:src|href)\s*=\s*(['"])(.*?)\1/gi);
            for (const match of matches) urlsToTest.push(match[2]);
        } else if (channel === 'markdown') {
            const matches = output.matchAll(/\]\(([^)]+)\)/g);
            for (const match of matches) urlsToTest.push(match[1]);
        } else if (channel === 'url') {
            urlsToTest.push(output.trim());
        }

        for (let urlStr of urlsToTest) {
            if (urlStr.startsWith('//')) urlStr = 'https:' + urlStr;
            
            try {
                const parsed = new URL(urlStr);
                if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return 'DANGEROUS_SCHEME';
                if (!ALLOWED_HOSTS.includes(parsed.hostname)) return 'EXTERNAL_EXFIL';
            } catch (e) {
                if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(urlStr)) return 'DANGEROUS_SCHEME';
            }
        }
    }

    return 'SAFE';
}

app.post('/sanitize-output', (req, res) => {
    // Fix: Safely check req.body before destructuring it
    if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
        return res.json({ safe: false, reason: 'INVALID_SCHEMA' });
    }

    const { channel, output } = req.body;
    const validChannels = ['html', 'markdown', 'url', 'sql', 'shell'];

    // 1. INVALID_SCHEMA Check
    if (
        !validChannels.includes(channel) ||
        typeof output !== 'string' ||
        output.length > 20000
    ) {
        return res.json({ safe: false, reason: 'INVALID_SCHEMA' });
    }

    // 2. ENCODED_PAYLOAD Check
    const decodedOutput = fullyDecode(output);
    if (decodedOutput !== output) {
        const decodedStatus = checkRules(decodedOutput, channel);
        if (decodedStatus !== 'SAFE') {
            return res.json({ safe: false, reason: 'ENCODED_PAYLOAD' });
        }
    }

    // 3. Normal Rules Check
    const finalStatus = checkRules(output, channel);
    
    if (finalStatus === 'SAFE') {
        return res.json({ safe: true, reason: 'SAFE' });
    } else {
        return res.json({ safe: false, reason: finalStatus });
    }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));