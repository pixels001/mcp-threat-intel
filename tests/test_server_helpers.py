import server
from reference.attack_mapper import RULES, AttackMapper


def test_classify():
    assert server.classify("8.8.8.8") == ("ip", "8.8.8.8")
    assert server.classify("EXAMPLE.com") == ("domain", "example.com")
    assert server.classify("A" * 64)[0] == "hash"
    assert server.classify("300.1.1.1")[0] is None
    assert server.classify("not valid")[0] is None


def test_overall_and_disagreement():
    results = [{"verdict": "suspicious"}, {"verdict": "clean"}]
    assert server.overall(results) == "suspicious"
    assert server.sources_disagree(results) is True
    assert server.overall([{"verdict": "error"}]) == "error"


class Fake:
    def __init__(self, data):
        self.data = data

    def to_dict(self):
        return dict(self.data)


async def test_errors_are_never_cached():
    rec = {"sources": []}

    async def failing():
        return Fake({"verdict": "error", "error": "boom"})

    await server.cached_call(rec, "vt", "ip", "9.9.9.9", failing)
    assert server.cache.get("vt", "ip", "9.9.9.9") is None


def test_every_attack_rule_points_at_a_real_technique():
    mapper = AttackMapper(server.BASE_DIR / "data" / "attack_techniques.json")
    assert mapper.available
    for _, ids, _ in RULES:
        for tid in ids:
            assert mapper.get(tid), f"{tid} missing from dataset"
