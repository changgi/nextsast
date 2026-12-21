// CRYPTO-BS-003 양성 — CBC 인데 HMAC·GCM 같은 인증이 파일 어디에도 없다
const crypto = require('crypto');
function encryptPlain(data, key, iv) {
  const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}
