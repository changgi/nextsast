"""rules/world_class — NextSAST v7.1 세계최고 취약점 탐지 룰셋"""
from .ultra_rules_engine import UltraRule, UltraRulesEngine, Severity, Category, ULTRA_RULES
from .ultra_rules_extended import EXTENDED_RULES
from .ultra_rules_part3 import PART3_RULES

# 전체 통합 룰셋
ALL_ULTRA_RULES = ULTRA_RULES + EXTENDED_RULES + PART3_RULES

def get_ultra_engine() -> UltraRulesEngine:
    """135개 규칙 / 492패턴 통합 엔진 반환"""
    return UltraRulesEngine(ALL_ULTRA_RULES)

__all__ = [
    "UltraRule", "UltraRulesEngine", "Severity", "Category",
    "ULTRA_RULES", "EXTENDED_RULES", "PART3_RULES",
    "ALL_ULTRA_RULES", "get_ultra_engine",
]

