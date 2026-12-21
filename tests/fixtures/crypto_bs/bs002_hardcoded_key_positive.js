// CRYPTO-BS-002 양성 — 소스에 고정된 키·IV
const crypto = require('crypto');
const key = Buffer.from('0123456789abcdef0123456789abcdef');
const iv = '0000000000000000';
const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
