// vulnerable_app.js
// KISA 47개 보안약점 Node.js/Express 실습 예제 (교육 목적)
// 경고: 절대 운영 환경에 배포하지 마십시오.

const express = require('express');
const mysql = require('mysql2');
const exec = require('child_process').exec;
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');
const serialize = require('node-serialize');

const app = express();
app.use(express.json());

// ── KISA-2-05 하드코딩된 비밀 정보 ──────────────────────────
const DB_PASSWORD = "P@ssw0rd!2025";
const JWT_SECRET   = "super_secret_key";
const AWS_KEY      = "AKIAIOSFODNN7EXAMPLE";
const AWS_SECRET   = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const GITHUB_TOKEN = "ghp_ABCDEF1234567890ABCDEF1234567890ABC";

// ── KISA-1-01 SQL 삽입 ─────────────────────────────────────
app.get('/user', (req, res) => {
    const { username } = req.query;
    const conn = mysql.createConnection({ password: DB_PASSWORD });
    // 취약: 사용자 입력을 SQL에 직접 삽입
    const query = `SELECT * FROM users WHERE username = '${username}'`;
    conn.query(query, (err, results) => res.json(results));
});

// ── KISA-1-02 코드 삽입 (eval) ────────────────────────────
app.post('/calculate', (req, res) => {
    const { expression } = req.body;
    // 취약: eval()로 임의 코드 실행 → RCE
    const result = eval(expression);
    res.json({ result });
});

// ── KISA-1-03 경로 조작 ────────────────────────────────────
app.get('/file', (req, res) => {
    const { name } = req.query;
    // 취약: path.join 이후 검증 없이 파일 읽기
    const filePath = path.join('/var/data', name);
    res.send(fs.readFileSync(filePath, 'utf8'));
});

// ── KISA-1-05 OS 명령어 삽입 ─────────────────────────────
app.get('/ping', (req, res) => {
    const { host } = req.query;
    // 취약: 사용자 입력을 shell 명령어에 직접 삽입
    exec(`ping -c 1 ${host}`, (err, stdout) => res.send(stdout));
});

// ── KISA-1-08 CSRF 취약점 ─────────────────────────────────
app.post('/transfer', (req, res) => {
    const { to, amount } = req.body;
    // 취약: CSRF 토큰 검증 없이 상태 변경 처리
    processTransfer(to, amount);
    res.json({ success: true });
});

// ── KISA-2-17 JWT 서명 미검증 ────────────────────────────
app.get('/profile', (req, res) => {
    const token = req.headers.authorization;
    // 취약: 서명 검증 없이 JWT 디코딩
    const payload = jwt.decode(token);
    // 취약: 'none' 알고리즘 허용
    const decoded = jwt.verify(token, JWT_SECRET, { algorithms: ['none', 'HS256'] });
    res.json(decoded);
});

// ── KISA-5-05 역직렬화 취약점 ────────────────────────────
app.post('/deserialize', (req, res) => {
    const { data } = req.body;
    // 취약: node-serialize의 임의 코드 실행 가능
    const obj = serialize.unserialize(data);
    res.json(obj);
});

// ── SSRF 취약점 (OWASP A08:2025) ─────────────────────────
const axios = require('axios');
app.get('/proxy', async (req, res) => {
    const { url } = req.query;
    // 취약: 사용자 제공 URL로 서버에서 요청 → SSRF
    const response = await axios.get(url);
    res.send(response.data);
});

// ── CORS 와일드카드 ────────────────────────────────────────
app.use((req, res, next) => {
    // 취약: 모든 출처(*)에서의 요청 허용
    res.header('Access-Control-Allow-Origin', '*');
    res.header('Access-Control-Allow-Methods', '*');
    next();
});

// ── KISA-4-01 오류 정보 노출 ──────────────────────────────
app.use((err, req, res, next) => {
    // 취약: 상세 스택 트레이스를 클라이언트에 노출
    res.status(500).json({
        error: err.message,
        stack: err.stack,
        internalDetails: err
    });
});

// ── 로그 민감정보 노출 ────────────────────────────────────
function processPayment(card, cvv, amount) {
    // 취약: 카드번호, CVV를 로그에 기록
    console.log(`[INFO] 결제: card=${card}, cvv=${cvv}, amount=${amount}`);
    console.log(`[DEBUG] token=${JWT_SECRET}, aws_key=${AWS_KEY}`);
}

// ── 디버그 코드 미제거 ─────────────────────────────────────
app.get('/admin', (req, res) => {
    // TODO: 인증 추가 필요
    // debugger;  // 취약: 디버거 코드
    console.log('Admin endpoint accessed - DEBUG MODE ON');
    res.json({ admin: true, secret: JWT_SECRET });
});

function processTransfer(to, amount) { /* ... */ }

app.listen(3000);
