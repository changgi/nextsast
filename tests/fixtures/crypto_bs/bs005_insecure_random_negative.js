// CRYPTO-BS-005 음성 — 화면 색상용 난수(UI)
function pickColor() {
  const hue = Math.floor(Math.random() * 360);
  return `hsl(${hue}, 70%, 50%)`;
}
