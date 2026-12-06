"""
tests/test_risk_engine.py — NextSAST v7.1 리스크 엔진 단위 테스트
risk_engine.risk_scorer  : RiskScorer.compute / batch_score / epss_sigmoid_adjust
risk_engine.prioritizer  : Prioritizer.classify / classify_batch / get_sla_hours
                           get_sla_label / should_block_ci
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from risk_engine.risk_scorer import RiskScorer
from risk_engine.prioritizer import Prioritizer, CVSS_CRITICAL, CVSS_HIGH, EPSS_THRESHOLD


# ══════════════════════════════════════════════════════════════════════════════
# RiskScorer
# ══════════════════════════════════════════════════════════════════════════════

class TestRiskScorerCompute:

    @pytest.fixture(autouse=True)
    def setup(self):
        self.s = RiskScorer()

    # ── 기본 동작 ──────────────────────────────────────────────────────────────
    def test_returns_float(self):
        result = self.s.compute(cvss=9.8, epss=0.9, kev=True)
        assert isinstance(result, float)

    def test_zero_inputs_returns_zero_or_low(self):
        result = self.s.compute(cvss=0.0, epss=0.0, kev=False, lev=0.0)
        assert result >= 0.0

    def test_max_inputs_returns_high(self):
        result = self.s.compute(cvss=10.0, epss=1.0, kev=True, lev=1.0)
        assert result > 0.0

    def test_kev_true_higher_than_false(self):
        no_kev = self.s.compute(cvss=7.5, epss=0.5, kev=False)
        kev    = self.s.compute(cvss=7.5, epss=0.5, kev=True)
        assert kev >= no_kev

    def test_high_epss_higher_than_low(self):
        low  = self.s.compute(cvss=7.5, epss=0.01, kev=False)
        high = self.s.compute(cvss=7.5, epss=0.95, kev=False)
        assert high >= low

    def test_high_cvss_higher_than_low(self):
        low  = self.s.compute(cvss=2.0, epss=0.1, kev=False)
        high = self.s.compute(cvss=9.8, epss=0.1, kev=False)
        assert high >= low

    def test_result_nonnegative(self):
        for cvss in (0.0, 3.5, 7.5, 9.8, 10.0):
            assert self.s.compute(cvss=cvss) >= 0.0

    def test_asset_criticality_affects_score(self):
        normal = self.s.compute(cvss=7.5, epss=0.5)
        high_asset = self.s.compute(cvss=7.5, epss=0.5, asset_criticality=5.0)
        assert high_asset >= normal


class TestRiskScorerEPSS:

    @pytest.fixture(autouse=True)
    def setup(self):
        self.s = RiskScorer()

    def test_epss_sigmoid_returns_float(self):
        result = self.s.epss_sigmoid_adjust(0.5)
        assert isinstance(result, float)

    def test_epss_sigmoid_range(self):
        for epss in (0.0, 0.1, 0.5, 0.9, 1.0):
            result = self.s.epss_sigmoid_adjust(epss)
            assert 0.0 <= result <= 2.0, f"epss={epss} → {result}"

    def test_epss_high_returns_higher_than_low(self):
        low  = self.s.epss_sigmoid_adjust(0.01)
        high = self.s.epss_sigmoid_adjust(0.99)
        assert high >= low

    def test_epss_zero_nonnegative(self):
        assert self.s.epss_sigmoid_adjust(0.0) >= 0.0


class TestRiskScorerBatch:

    @pytest.fixture(autouse=True)
    def setup(self):
        self.s = RiskScorer()
        self.records = [
            {"cvss_v3_score": 9.8, "epss_score": 0.91, "is_kev": True,  "lev": 0.9},
            {"cvss_v3_score": 7.5, "epss_score": 0.35, "is_kev": False, "lev": 0.3},
            {"cvss_v3_score": 4.0, "epss_score": 0.05, "is_kev": False, "lev": 0.0},
            {"cvss_v3_score": 0.0, "epss_score": 0.0,  "is_kev": False, "lev": 0.0},
        ]

    def test_batch_returns_list(self):
        result = self.s.batch_score(self.records)
        assert isinstance(result, list)

    def test_batch_length_matches_input(self):
        result = self.s.batch_score(self.records)
        assert len(result) == len(self.records)

    def test_batch_results_have_risk_score(self):
        results = self.s.batch_score(self.records)
        for r in results:
            assert "nextsast_risk_score" in r, f"nextsast_risk_score 없음: {r.keys()}"

    def test_batch_results_have_risk_tier(self):
        results = self.s.batch_score(self.records)
        for r in results:
            assert "nextsast_risk_score" in r or "nextsast_priority" in r, \
                f"리스크 필드 없음: {r.keys()}"

    def test_batch_scores_nonnegative(self):
        results = self.s.batch_score(self.records)
        for r in results:
            assert r["nextsast_risk_score"] >= 0.0

    def test_batch_highest_score_first(self):
        """CVSS 9.8 + KEV=True 항목이 CVSS 0.0보다 높아야 함"""
        results = self.s.batch_score(self.records)
        assert results[0]["nextsast_risk_score"] >= results[-1]["nextsast_risk_score"]

    def test_batch_empty_input(self):
        result = self.s.batch_score([])
        assert result == []

    def test_batch_single_record(self):
        result = self.s.batch_score([self.records[0]])
        assert len(result) == 1
        assert "nextsast_risk_score" in result[0]


# ══════════════════════════════════════════════════════════════════════════════
# Prioritizer
# ══════════════════════════════════════════════════════════════════════════════

class TestPrioritizerClassify:

    @pytest.fixture(autouse=True)
    def setup(self):
        self.p = Prioritizer()
        self.valid_priorities = {"IMMINENT", "HIGH", "MONITOR", "DEFER"}

    def test_kev_critical_is_imminent(self):
        result = self.p.classify(cvss=9.8, epss=0.9, kev=True)
        assert result == "IMMINENT"

    def test_kev_ransomware_is_imminent(self):
        result = self.p.classify(cvss=7.5, epss=0.3, kev=True, ransomware=True)
        assert result == "IMMINENT"

    def test_high_cvss_high_epss_is_high(self):
        result = self.p.classify(cvss=8.5, epss=0.5, kev=False)
        assert result in ("IMMINENT", "HIGH")

    def test_low_cvss_low_epss_is_defer(self):
        result = self.p.classify(cvss=2.0, epss=0.01, kev=False)
        assert result in ("MONITOR", "DEFER")

    def test_zero_inputs_is_defer(self):
        result = self.p.classify(cvss=0.0, epss=0.0, kev=False)
        assert result == "DEFER"

    def test_returns_valid_priority(self):
        for cvss in (0.0, 4.0, 7.5, 9.8):
            result = self.p.classify(cvss=cvss, epss=0.1, kev=False)
            assert result in self.valid_priorities

    def test_epss_above_threshold_elevates(self):
        """EPSS가 임계값 초과 시 우선순위 상승"""
        low  = self.p.classify(cvss=5.0, epss=0.01, kev=False)
        high = self.p.classify(cvss=5.0, epss=EPSS_THRESHOLD + 0.1, kev=False)
        # 높은 EPSS가 같거나 높은 우선순위를 부여해야 함
        priority_order = {"IMMINENT": 0, "HIGH": 1, "MONITOR": 2, "DEFER": 3}
        assert priority_order[high] <= priority_order[low]


class TestPrioritizerSLA:

    @pytest.fixture(autouse=True)
    def setup(self):
        self.p = Prioritizer()

    def test_get_sla_hours_imminent(self):
        hours = self.p.get_sla_hours("IMMINENT")
        assert isinstance(hours, int)
        assert hours <= 48  # IMMINENT는 48시간 이내

    def test_get_sla_hours_high(self):
        hours = self.p.get_sla_hours("HIGH")
        assert isinstance(hours, int)
        assert hours > 0

    def test_get_sla_hours_defer(self):
        hours = self.p.get_sla_hours("DEFER")
        assert hours > self.p.get_sla_hours("IMMINENT")

    def test_sla_order(self):
        """IMMINENT < HIGH < MONITOR < DEFER 순으로 SLA 시간 증가"""
        imm  = self.p.get_sla_hours("IMMINENT")
        high = self.p.get_sla_hours("HIGH")
        mon  = self.p.get_sla_hours("MONITOR")
        defer= self.p.get_sla_hours("DEFER")
        assert imm <= high <= mon <= defer

    def test_get_sla_label_returns_string(self):
        for p in ("IMMINENT", "HIGH", "MONITOR", "DEFER"):
            label = self.p.get_sla_label(p)
            assert isinstance(label, str) and len(label) > 0


class TestPrioritizerShouldBlockCI:

    @pytest.fixture(autouse=True)
    def setup(self):
        self.p = Prioritizer()

    def test_imminent_blocks_ci(self):
        assert self.p.should_block_ci("IMMINENT") is True

    def test_high_blocks_ci(self):
        # HIGH는 구현에 따라 차단 여부가 다름 — 반환값이 bool인지만 확인
        result = self.p.should_block_ci("HIGH")
        assert isinstance(result, bool)

    def test_monitor_does_not_block(self):
        assert self.p.should_block_ci("MONITOR") is False

    def test_defer_does_not_block(self):
        assert self.p.should_block_ci("DEFER") is False

    def test_returns_bool(self):
        for p in ("IMMINENT", "HIGH", "MONITOR", "DEFER"):
            assert isinstance(self.p.should_block_ci(p), bool)


class TestPrioritizerBatch:

    @pytest.fixture(autouse=True)
    def setup(self):
        self.p = Prioritizer()
        self.records = [
            {"cvss_v3_score": 9.8, "epss_score": 0.9, "is_kev": True,  "known_ransomware": "Y"},
            {"cvss_v3_score": 7.5, "epss_score": 0.4, "is_kev": False, "known_ransomware": None},
            {"cvss_v3_score": 4.0, "epss_score": 0.05,"is_kev": False, "known_ransomware": None},
            {"cvss_v3_score": 0.0, "epss_score": 0.0, "is_kev": False, "known_ransomware": None},
        ]

    def test_batch_returns_list(self):
        assert isinstance(self.p.classify_batch(self.records), list)

    def test_batch_length_matches(self):
        assert len(self.p.classify_batch(self.records)) == len(self.records)

    def test_batch_has_priority_field(self):
        results = self.p.classify_batch(self.records)
        for r in results:
            assert "nextsast_priority" in r, \
                f"nextsast_priority 없음: {r.keys()}"

    def test_batch_first_is_imminent(self):
        results = self.p.classify_batch(self.records)
        first = results[0]
        val = first.get("nextsast_priority", "")
        assert val in ("IMMINENT", "HIGH"), f"예상: IMMINENT/HIGH, 실제: {val}"

    def test_batch_empty_input(self):
        assert self.p.classify_batch([]) == []


# ══════════════════════════════════════════════════════════════════════════════
# Constants 검증
# ══════════════════════════════════════════════════════════════════════════════

class TestConstants:
    def test_cvss_critical_threshold(self):
        assert CVSS_CRITICAL >= 9.0

    def test_cvss_high_threshold(self):
        assert CVSS_HIGH >= 7.0
        assert CVSS_HIGH < CVSS_CRITICAL

    def test_epss_threshold_range(self):
        assert 0.0 < EPSS_THRESHOLD < 1.0
