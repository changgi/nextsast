// CRYPTO-BS-003 음성 — Encrypt-then-MAC(HMAC-SHA-256) 구성
const crypto = require('crypto');
function encryptThenMac(data, key, iv) {
  const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
  const enc = Buffer.concat([cipher.update(data), cipher.final()]);
  const tag = crypto.createHmac('sha256', key).update(enc).digest();
  return Buffer.concat([enc, tag]);
}
