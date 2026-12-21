// CRYPTO-BS-002 음성 — 키는 환경변수, IV 는 매번 CSPRNG
const crypto = require('crypto');
const key = process.env.AES_KEY;
const iv = crypto.randomBytes(12);
const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(key, 'hex'), iv);
