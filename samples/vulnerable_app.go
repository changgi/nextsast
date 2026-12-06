// samples/vulnerable_app.go — NextSAST v5.0 Go 취약 코드 샘플
// 각 취약점에 주석으로 KISA 코드, CWE, OWASP 태그 표시
// ❌ 실제 운영 코드에 사용 금지

package main

import (
	"crypto/md5"    //nolint
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"os/exec"
)

// ── CWE-89: SQL Injection ─────────────────────────────────────────────────────
// KISA: CWE-89 / OWASP: A03 / ISMS-P: 2.10.1
func getUserByID(db *sql.DB, userID string) {
	// ❌ 취약: 사용자 입력을 직접 쿼리에 삽입
	query := "SELECT * FROM users WHERE id = '" + userID + "'"
	rows, err := db.Query(query) // SQL Injection 발생 가능
	if err != nil {
		log.Fatal(err)
	}
	defer rows.Close()
}

// ✅ 안전: Prepared Statement 사용
func getUserByIDSafe(db *sql.DB, userID string) {
	rows, err := db.Query("SELECT * FROM users WHERE id = ?", userID)
	if err != nil {
		log.Fatal(err)
	}
	defer rows.Close()
}

// ── CWE-78: OS Command Injection ─────────────────────────────────────────────
// KISA: CWE-78 / OWASP: A03 / ISMS-P: 2.10.2
func pingHost(host string) {
	// ❌ 취약: 사용자 입력을 셸 명령어에 직접 삽입
	cmd := exec.Command("sh", "-c", "ping -c 1 "+host) // Command Injection
	out, _ := cmd.Output()
	fmt.Println(string(out))
}

// ── CWE-798: Hardcoded Credentials ───────────────────────────────────────────
// KISA: CWE-798 / OWASP: A07 / ISMS-P: 2.7.1
const (
	dbPassword   = "SuperSecret123!"  // ❌ 하드코딩된 DB 비밀번호
	apiSecretKey = "sk-hardcoded-key" // ❌ 하드코딩된 API 키
	jwtSecret    = "my_jwt_secret"    // ❌ 하드코딩된 JWT 시크릿
)

// ── CWE-326: Weak Cryptography ────────────────────────────────────────────────
// KISA: CWE-326 / OWASP: A02 / ISMS-P: 2.7.3
func hashPasswordWeak(password string) string {
	// ❌ 취약: MD5는 암호화 해시로 사용하면 안 됨
	h := md5.New() //nolint
	h.Write([]byte(password))
	return fmt.Sprintf("%x", h.Sum(nil))
}

// ── CWE-22: Path Traversal ────────────────────────────────────────────────────
// KISA: CWE-22 / OWASP: A01
func readFile(w http.ResponseWriter, r *http.Request) {
	filename := r.URL.Query().Get("file")
	// ❌ 취약: 경로 검증 없이 파일 읽기 (Path Traversal)
	http.ServeFile(w, r, "/var/www/"+filename)
}

// ── CWE-601: Open Redirect ────────────────────────────────────────────────────
// KISA: CWE-601 / OWASP: A01
func redirect(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	// ❌ 취약: 검증 없는 외부 리다이렉트
	http.Redirect(w, r, target, http.StatusFound)
}

// ── CWE-918: SSRF ─────────────────────────────────────────────────────────────
// KISA: CWE-918 / OWASP: A10
func fetchURL(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	// ❌ 취약: 내부 네트워크 접근 가능 (SSRF)
	resp, err := http.Get(target) //nolint
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	defer resp.Body.Close()
}

// ── 신뢰성 안티패턴 ───────────────────────────────────────────────────────────
func fetchDataNoTimeout() {
	// ❌ REL-001: Timeout 미설정 HTTP 요청
	resp, err := http.Get("https://example.com/api") //nolint
	if err != nil {
		return
	}
	defer resp.Body.Close()
}

func main() {
	http.HandleFunc("/file",     readFile)
	http.HandleFunc("/redirect", redirect)
	http.HandleFunc("/fetch",    fetchURL)

	fmt.Println("서버 시작... (취약한 예시 코드입니다)")
	_ = dbPassword   // suppress unused warning
	_ = apiSecretKey
	_ = jwtSecret
	log.Fatal(http.ListenAndServe(":8080", nil))
}
