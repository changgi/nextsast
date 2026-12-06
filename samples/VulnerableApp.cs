// samples/VulnerableApp.cs — NextSAST v5.0 C# 취약 코드 샘플
// 각 취약점에 KISA 코드, CWE, OWASP 태그 표시
// ❌ 실제 운영 코드에 사용 금지

using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Web;
using System.Web.Mvc;

namespace VulnerableApp.Controllers
{
    // ── CWE-89: SQL Injection ─────────────────────────────────────────────────
    // KISA: CWE-89 / OWASP: A03 / ISMS-P: 2.10.1
    public class UserController : Controller
    {
        private const string ConnStr =
            "Server=db;Database=app;User Id=sa;Password=P@ssw0rd!"; // ❌ CWE-798

        [HttpGet]
        public ActionResult GetUser(string userId)
        {
            using (var conn = new SqlConnection(ConnStr))
            {
                conn.Open();
                // ❌ 취약: 문자열 연결로 SQL 구성 → SQL Injection
                string query = "SELECT * FROM Users WHERE Id = '" + userId + "'";
                var cmd = new SqlCommand(query, conn);
                var reader = cmd.ExecuteReader();
                // ...
            }
            return View();
        }

        // ✅ 안전: SqlParameter 사용
        public ActionResult GetUserSafe(string userId)
        {
            using (var conn = new SqlConnection(ConnStr))
            {
                conn.Open();
                string query = "SELECT * FROM Users WHERE Id = @Id";
                var cmd = new SqlCommand(query, conn);
                cmd.Parameters.AddWithValue("@Id", userId);
                var reader = cmd.ExecuteReader();
            }
            return View();
        }
    }

    // ── CWE-79: XSS (Cross-Site Scripting) ──────────────────────────────────
    // KISA: CWE-79 / OWASP: A03 / ISMS-P: 2.10.1
    public class ContentController : Controller
    {
        [HttpGet]
        public ActionResult ShowContent(string input)
        {
            // ❌ 취약: 사용자 입력 직접 반환 → Reflected XSS
            return Content("<html><body>" + input + "</body></html>", "text/html");
        }

        // ✅ 안전: HTML 인코딩
        public ActionResult ShowContentSafe(string input)
        {
            return Content(
                "<html><body>" + HttpUtility.HtmlEncode(input) + "</body></html>",
                "text/html"
            );
        }
    }

    // ── CWE-78: OS Command Injection ─────────────────────────────────────────
    // KISA: CWE-78 / OWASP: A03 / ISMS-P: 2.10.2
    public class AdminController : Controller
    {
        [HttpPost]
        public ActionResult RunDiagnostic(string host)
        {
            // ❌ 취약: 셸 명령어에 사용자 입력 직접 삽입
            var psi = new ProcessStartInfo("cmd.exe", "/c ping " + host)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true
            };
            var proc = Process.Start(psi);
            string output = proc.StandardOutput.ReadToEnd();
            return Content(output);
        }
    }

    // ── CWE-326: Weak Cryptography ───────────────────────────────────────────
    // KISA: CWE-326 / OWASP: A02 / ISMS-P: 2.7.3
    public class CryptoController
    {
        public string HashPasswordMD5(string password)
        {
            // ❌ 취약: MD5는 충돌 가능, 비밀번호 해시로 부적합
            using (var md5 = MD5.Create())
            {
                byte[] hash = md5.ComputeHash(Encoding.UTF8.GetBytes(password));
                return BitConverter.ToString(hash).Replace("-", "").ToLower();
            }
        }

        public string HashPasswordSHA1(string password)
        {
            // ❌ 취약: SHA-1도 충돌 가능
            using (var sha1 = SHA1.Create())
            {
                byte[] hash = sha1.ComputeHash(Encoding.UTF8.GetBytes(password));
                return BitConverter.ToString(hash).Replace("-", "").ToLower();
            }
        }

        public string EncryptDES(string plaintext, byte[] key)
        {
            // ❌ 취약: DES는 56비트 키 → 브루트포스 가능
            using (var des = DES.Create())
            {
                des.Key = key;
                // ...
                return plaintext;
            }
        }
    }

    // ── CWE-22: Path Traversal ────────────────────────────────────────────────
    // KISA: CWE-22 / OWASP: A01
    public class FileController : Controller
    {
        [HttpGet]
        public ActionResult Download(string filename)
        {
            // ❌ 취약: 경로 검증 없이 파일 반환 → Path Traversal
            string filePath = @"C:\uploads\" + filename;
            byte[] fileData = System.IO.File.ReadAllBytes(filePath);
            return File(fileData, "application/octet-stream", filename);
        }
    }

    // ── CWE-601: Open Redirect ────────────────────────────────────────────────
    // KISA: CWE-601 / OWASP: A01
    public class AuthController : Controller
    {
        [HttpGet]
        public ActionResult Login(string returnUrl)
        {
            // ❌ 취약: 검증 없는 외부 리다이렉트
            if (IsAuthenticated())
                return Redirect(returnUrl);
            return View();
        }

        private bool IsAuthenticated() => false; // placeholder
    }

    // ── CWE-798: Hardcoded Secrets ────────────────────────────────────────────
    // KISA: CWE-798 / OWASP: A07 / ISMS-P: 2.7.1
    public class AppConfig
    {
        // ❌ 하드코딩된 자격증명
        public const string DbPassword  = "admin123!";
        public const string ApiKey      = "sk-live-hardcoded-api-key-12345";
        public const string JwtSecret   = "my-super-secret-jwt-key";
        public const string AwsSecret   = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    }

    // ── CWE-502: Unsafe Deserialization ──────────────────────────────────────
    // KISA: CWE-502 / OWASP: A08 / ISMS-P: 2.10.3
    public class DataProcessor
    {
        public object DeserializeUnsafe(byte[] data)
        {
            // ❌ 취약: BinaryFormatter는 안전하지 않은 역직렬화
            var formatter = new System.Runtime.Serialization.Formatters.Binary.BinaryFormatter();
            using (var ms = new MemoryStream(data))
            {
                return formatter.Deserialize(ms); // RCE 가능
            }
        }
    }

    // ── CWE-918: SSRF ─────────────────────────────────────────────────────────
    // KISA: CWE-918 / OWASP: A10
    public class ProxyController : Controller
    {
        [HttpGet]
        public ActionResult Fetch(string url)
        {
            // ❌ 취약: 내부 네트워크 요청 가능 (SSRF)
            using (var client = new WebClient())
            {
                string result = client.DownloadString(url);
                return Content(result);
            }
        }
    }
}
