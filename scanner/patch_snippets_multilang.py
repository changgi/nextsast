"""
scanner/patch_snippets_multilang.py
NextSAST v7.1.0 — Kotlin·Swift·Rust·TypeScript 패치 스니펫

참조:
  KISA SW보안약점 진단가이드 (SV-1~SV-EG-2)
  OWASP Top 10 2021
  CWE Top 25 2023
  po3nyo.tistory.com/91~95
"""
from __future__ import annotations
from typing import Dict

MULTILANG_PATCH_DB: Dict[str, Dict] = {

    # ── Kotlin ─────────────────────────────────────────────────────────────────
    "ULTRA-KT-SQLI-001": {
        "cwe": "CWE-89", "owasp": "A03:2021",
        "name": "Kotlin SQL Injection",
        "patches": {
            "kotlin": {
                "before": 'db.rawQuery("SELECT * FROM t WHERE id=" + userId)',
                "after": 'db.rawQuery("SELECT * FROM t WHERE id=?", arrayOf(userId))',
                "explanation": "Room/SQLite 파라미터 바인딩으로 SQL Injection 방지",
                "ref": "KISA SV-EG-1 / Android Room DAO",
            }
        }
    },
    "ULTRA-KT-LOG-001": {
        "cwe": "CWE-532", "owasp": "A09:2021",
        "name": "Kotlin 민감 데이터 로깅",
        "patches": {
            "kotlin": {
                "before": 'Log.d("Auth", "pw=$password")',
                "after": '// 민감 정보 Logcat 출력 제거\nLog.d("Auth", "로그인 시도")',
                "explanation": "민감 정보를 Logcat에 출력하면 ADB 연결 기기에서 노출됨",
                "ref": "KISA SV-20 / Android 보안 가이드",
            }
        }
    },
    "ULTRA-KT-CRYPTO-001": {
        "cwe": "CWE-327", "owasp": "A02:2021",
        "name": "Kotlin 취약한 암호화",
        "patches": {
            "kotlin": {
                "before": 'Cipher.getInstance("AES")  // ECB 기본',
                "after": 'Cipher.getInstance("AES/GCM/NoPadding")  // GCM 인증 암호화',
                "explanation": "AES ECB는 패턴 노출 위험. GCM 모드(인증 암호화) 사용",
                "ref": "KISA SV-21 / NIST FIPS 197 / KISA 암호알고리즘 안내서",
            }
        }
    },

    # ── Swift ──────────────────────────────────────────────────────────────────
    "ULTRA-SW-KEYCHAIN-001": {
        "cwe": "CWE-312", "owasp": "A02:2021",
        "name": "Swift UserDefaults 민감 데이터 저장",
        "patches": {
            "swift": {
                "before": 'UserDefaults.standard.set(token, forKey: "auth_token")',
                "after": "let data = token.data(using: .utf8)!\nlet query: [String:Any] = [kSecClass as String: kSecClassGenericPassword,\n  kSecAttrAccount as String: \"auth_token\", kSecValueData as String: data]\nSecItemAdd(query as CFDictionary, nil)",
                "explanation": "민감 데이터는 UserDefaults 대신 Keychain에 저장",
                "ref": "KISA SV-20 / Apple Keychain Services",
            }
        }
    },
    "ULTRA-SW-ATS-001": {
        "cwe": "CWE-319", "owasp": "A02:2021",
        "name": "Swift ATS 우회",
        "patches": {
            "swift": {
                "before": "NSAllowsArbitraryLoads: true",
                "after": "// NSAllowsArbitraryLoads 제거 (ATS 기본 활성화)\n// 특정 도메인만 예외: NSExceptionDomains",
                "explanation": "ATS 전체 비활성화 시 HTTP 연결 허용됨. 도메인별 예외만 적용",
                "ref": "Apple ATS / KISA 모바일 보안",
            }
        }
    },

    # ── Rust ───────────────────────────────────────────────────────────────────
    "ULTRA-RS-UNSAFE-001": {
        "cwe": "CWE-119", "owasp": "A04:2021",
        "name": "Rust unsafe 블록",
        "patches": {
            "rust": {
                "before": "unsafe { ptr::write(p, value); }",
                "after": "// 안전한 참조 사용\nif let Some(r) = reference.as_mut() { *r = value; }",
                "explanation": "unsafe 블록은 메모리 안전성 보장 없음. 안전한 Rust API 사용",
                "ref": "CWE-119 / Rust Unsafe Code Guidelines",
            }
        }
    },
    "ULTRA-RS-UNWRAP-001": {
        "cwe": "CWE-248", "owasp": "A04:2021",
        "name": "Rust unwrap() 패닉 위험",
        "patches": {
            "rust": {
                "before": "let value = result.unwrap();",
                "after": "let value = result?;  // ? 연산자로 에러 전파\n// 또는: let value = result.unwrap_or_default();",
                "explanation": "unwrap()은 None/Err 시 패닉 발생. ? 연산자 또는 match 사용",
                "ref": "Rust Error Handling / CWE-248",
            }
        }
    },
    "ULTRA-RS-HARDCODE-001": {
        "cwe": "CWE-798", "owasp": "A07:2021",
        "name": "Rust 하드코딩 자격증명",
        "patches": {
            "rust": {
                "before": 'const API_KEY: &str = "sk-hardcoded-secret";',
                "after": 'let api_key = std::env::var("API_KEY").expect("API_KEY 환경변수 미설정");',
                "explanation": "소스코드 하드코딩 비밀값은 VCS에 영구 노출됨",
                "ref": "KISA SV-20 / CWE-798",
            }
        }
    },

    # ── TypeScript ─────────────────────────────────────────────────────────────
    "ULTRA-TS-XSS-001": {
        "cwe": "CWE-79", "owasp": "A03:2021",
        "name": "TypeScript innerHTML XSS",
        "patches": {
            "typescript": {
                "before": "element.innerHTML = userInput;",
                "after": "import DOMPurify from 'dompurify';\nelement.innerHTML = DOMPurify.sanitize(userInput);\n// 또는: element.textContent = userInput;",
                "explanation": "innerHTML에 사용자 입력 직접 삽입 시 XSS 공격 가능",
                "ref": "KISA SV-2 / OWASP A03:2021 / po3nyo.tistory.com/91",
            }
        }
    },
    "ULTRA-TS-EVAL-001": {
        "cwe": "CWE-94", "owasp": "A03:2021",
        "name": "TypeScript eval() 사용",
        "patches": {
            "typescript": {
                "before": "const result = eval(userInput);",
                "after": "// JSON 파싱: JSON.parse(userInput)\n// 함수 매핑: const fn = handlers[action]; fn?.(args)",
                "explanation": "eval()은 임의 코드 실행 허용. 정적 함수 매핑 사용",
                "ref": "CWE-94 / OWASP A03:2021",
            }
        }
    },
    "ULTRA-TS-JWT-001": {
        "cwe": "CWE-347", "owasp": "A07:2021",
        "name": "TypeScript JWT 검증 없음",
        "patches": {
            "typescript": {
                "before": "const payload = jwt.decode(token);  // 서명 검증 없음",
                "after": "const payload = jwt.verify(token, process.env.JWT_SECRET!);",
                "explanation": "jwt.decode()는 서명 미검증. jwt.verify()로 서명 반드시 검증",
                "ref": "CWE-347 / OWASP A07:2021",
            }
        }
    },
    "ULTRA-TS-PROTO-001": {
        "cwe": "CWE-1321", "owasp": "A03:2021",
        "name": "TypeScript 프로토타입 오염",
        "patches": {
            "typescript": {
                "before": "Object.assign(target, userInput);",
                "after": "import merge from 'deepmerge';\nconst result = merge(target, userInput);",
                "explanation": "__proto__ 포함 입력으로 프로토타입 오염 가능. deepmerge 사용",
                "ref": "CWE-1321 / OWASP A03:2021",
            }
        }
    },
    "ULTRA-TS-REDIRECT-001": {
        "cwe": "CWE-601", "owasp": "A01:2021",
        "name": "TypeScript 오픈 리다이렉트",
        "patches": {
            "typescript": {
                "before": "res.redirect(req.query.returnUrl as string);",
                "after": "const ALLOWED = ['/dashboard', '/home', '/profile'];\nconst url = req.query.returnUrl as string;\nres.redirect(ALLOWED.includes(url) ? url : '/');",
                "explanation": "사용자 입력 URL로 무검증 리다이렉트 시 피싱 공격 가능",
                "ref": "CWE-601 / OWASP A01:2021",
            }
        }
    },
}

MULTILANG_PATCH_COUNT = len(MULTILANG_PATCH_DB)
