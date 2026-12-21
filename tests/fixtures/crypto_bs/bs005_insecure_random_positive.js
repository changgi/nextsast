// CRYPTO-BS-005 양성 — 토큰을 Math.random() 으로 만든다
function makeToken() {
  return Math.random().toString(36).slice(2);
}
