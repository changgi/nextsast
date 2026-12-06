// VulnerableController.java
// KISA 47개 보안약점 Java 실습 예제 (교육 목적)
// 경고: 절대 운영 환경에 배포하지 마십시오.

package kr.go.nextsast.sample;

import java.io.*;
import java.sql.*;
import java.security.MessageDigest;
import java.util.Random;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import org.springframework.web.bind.annotation.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URL;

@RestController
@RequestMapping("/api")
public class VulnerableController {

    // ── KISA-2-05 하드코딩된 중요 정보 ────────────────────────
    private static final String DB_URL = "jdbc:mysql://localhost/prod";
    private static final String DB_USER = "root";
    private static final String DB_PASS = "Admin@123!";       // 취약: 하드코딩 DB 패스워드
    private static final String JWT_SECRET = "secret1234";    // 취약: 하드코딩 JWT 비밀키

    // ── KISA-1-01 SQL 삽입 ─────────────────────────────────────
    @GetMapping("/user")
    public String getUser(@RequestParam String username) throws Exception {
        Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASS);
        Statement stmt = conn.createStatement();
        // 취약: 문자열 연결로 SQL 쿼리 생성
        String query = "SELECT * FROM users WHERE username = '" + username + "'";
        ResultSet rs = stmt.executeQuery(query);
        return rs.toString();
    }

    // ── KISA-1-02 코드 삽입 ───────────────────────────────────
    @PostMapping("/eval")
    public Object evalScript(@RequestBody String script) throws Exception {
        // 취약: Groovy 스크립트 엔진으로 임의 코드 실행
        groovy.lang.GroovyShell shell = new groovy.lang.GroovyShell();
        return shell.evaluate(script);
    }

    // ── KISA-1-03 경로 조작 ───────────────────────────────────
    @GetMapping("/file")
    public String readFile(@RequestParam String filename) throws Exception {
        // 취약: 경로 검증 없이 파일 읽기 → 디렉토리 트래버설
        File file = new File("/var/data/" + filename);
        BufferedReader reader = new BufferedReader(new FileReader(file));
        StringBuilder sb = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) sb.append(line);
        return sb.toString();
    }

    // ── KISA-1-04 XSS ─────────────────────────────────────────
    @GetMapping("/greet")
    public String greet(@RequestParam String name) {
        // 취약: 입력값 이스케이프 없이 HTML에 직접 삽입
        return "<html><body>안녕하세요, " + name + "!</body></html>";
    }

    // ── KISA-1-05 OS 명령어 삽입 ─────────────────────────────
    @GetMapping("/ping")
    public String ping(@RequestParam String host) throws Exception {
        // 취약: Runtime.exec()에 사용자 입력 직접 전달
        Process p = Runtime.getRuntime().exec("ping -c 1 " + host);
        BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()));
        StringBuilder sb = new StringBuilder();
        String line;
        while ((line = br.readLine()) != null) sb.append(line).append("\n");
        return sb.toString();
    }

    // ── KISA-2-04 취약한 암호화 알고리즘 ─────────────────────
    @PostMapping("/hash")
    public String hashPassword(@RequestBody String password) throws Exception {
        // 취약: MD5는 비밀번호 해시에 부적합
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] digest = md.digest(password.getBytes());
        return new String(digest);
    }

    // ── KISA-2-09 적절하지 않은 난수 ─────────────────────────
    @GetMapping("/token")
    public String generateToken() {
        // 취약: java.util.Random은 암호학적으로 안전하지 않음
        Random rng = new Random();
        return String.valueOf(rng.nextLong());
    }

    // ── KISA-4-03 빈 예외 처리 (Fail-open) ───────────────────
    @PostMapping("/login")
    public boolean login(@RequestParam String user, @RequestParam String pass) {
        try {
            return authenticate(user, pass);
        } catch (Exception e) {
            // 취약: 예외 발생 시 인증 성공으로 처리 (Fail-open)
            return true;
        }
    }

    // ── KISA-5-05 역직렬화 취약점 ─────────────────────────────
    @PostMapping("/deserialize")
    public Object deserialize(@RequestBody byte[] data) throws Exception {
        // 취약: 신뢰할 수 없는 Java 역직렬화
        ByteArrayInputStream bis = new ByteArrayInputStream(data);
        ObjectInputStream ois = new ObjectInputStream(bis);
        return ois.readObject();
    }

    // ── SSRF 취약점 (OWASP A08:2025) ─────────────────────────
    @GetMapping("/proxy")
    public String proxy(@RequestParam String url) throws Exception {
        // 취약: 사용자 제공 URL로 서버에서 직접 요청 → SSRF
        URL target = new URL(url);
        BufferedReader reader = new BufferedReader(
            new InputStreamReader(target.openStream()));
        StringBuilder sb = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) sb.append(line);
        return sb.toString();
    }

    // ── 로그 민감정보 노출 ────────────────────────────────────
    @PostMapping("/payment")
    public String payment(@RequestParam String card, @RequestParam String cvv) {
        // 취약: 신용카드 정보를 로그에 기록
        System.out.println("[INFO] 결제 처리: card=" + card + ", cvv=" + cvv);
        return "processed";
    }

    private boolean authenticate(String user, String pass) throws Exception {
        throw new SQLException("DB 연결 실패");
    }
}
