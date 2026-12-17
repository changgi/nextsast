#!/usr/bin/env python
# 개인정보 취약점 샘플 (한국 법령 위반)
import logging

# [취약] 주민등록번호 하드코딩 — ULTRA-PII-KR-001
# 개인정보보호법 제24조 위반
test_ssn = "901231-1234567"
resident_number = "8501011234567"

# [취약] 카드번호 노출 — ULTRA-PII-KR-005
# PCI-DSS 위반, 개인정보보호법 제23조(민감정보)
card_pan = "4532015112830366"
card_number = "4111111111111111"

# [취약] 로그에 비밀번호 출력 — ULTRA-PII-KR-006
logger = logging.getLogger(__name__)
def login(username, password):
    logger.info(f"로그인 시도: {username}, password={password}")

# [취약] 계좌번호 코드 저장
account_number = "110-1234-5678-90"
