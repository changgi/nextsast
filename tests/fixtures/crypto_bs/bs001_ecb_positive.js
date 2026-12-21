// CRYPTO-BS-001 양성 — Node crypto 의 AES-256-ECB
const crypto = require('crypto');

function encryptBlock(key, iv) {
  return crypto.createCipheriv('aes-256-ecb', key, iv);
}
