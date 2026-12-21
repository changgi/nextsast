"""rules/world_class — NextSAST v7.1 세계최고 취약점 탐지 룰셋"""
from .ultra_rules_engine import UltraRule, UltraRulesEngine, Severity, Category, ULTRA_RULES
from .ultra_rules_extended import EXTENDED_RULES
from .ultra_rules_part3 import PART3_RULES
from .ultra_rules_crypto_bs import CRYPTO_BS_RULES

# 전체 통합 룰셋 (Boneh–Shoup 암호 오용 P0 6종 포함)
ALL_ULTRA_RULES = ULTRA_RULES + EXTENDED_RULES + PART3_RULES + CRYPTO_BS_RULES

def get_ultra_engine() -> UltraRulesEngine:
    """Ultra Rules 통합 엔진 반환(엔진 61·확장 28·part3 46·crypto_bs 6 = 141룰)"""
    return UltraRulesEngine(ALL_ULTRA_RULES)

__all__ = [
    "UltraRule", "UltraRulesEngine", "Severity", "Category",
    "ULTRA_RULES", "EXTENDED_RULES", "PART3_RULES", "CRYPTO_BS_RULES",
    "ALL_ULTRA_RULES", "get_ultra_engine",
]
