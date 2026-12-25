import json
import re
import sys
from pathlib import Path

STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
    "can", "may", "has", "have", "not", "but", "any", "all", "its", "into",
    "which", "when", "where", "who", "than", "then", "also", "such", "used",
    "use", "using", "could", "would", "should", "will", "been", "being",
    "through", "other", "their", "there", "these", "those", "via", "allows",
}

# (regex, technique IDs, rationale). These are custom heuristics, not MITRE data.
RULES = [
    (r"remote code execution|execute arbitrary code|arbitrary code execution|sql injection|deserializ",
     ["T1190"], "Exploiting a flaw in an internet-facing application"),
    (r"brute[- ]?force|password guessing|password spray|credential stuffing",
     ["T1110"], "Repeated authentication attempts to guess credentials"),
    (r"phishing|spear[- ]?phish",
     ["T1566"], "Phishing messages used for initial access"),
    (r"command and control|\bc2\b|\bbeacon",
     ["T1071"], "Communication with attacker infrastructure over standard protocols"),
    (r"port scan|network scan|vulnerability scan|\bscanning\b",
     ["T1595"], "Active scanning of target infrastructure"),
    (r"privilege escalation|elevation of privilege|escalate privileges",
     ["T1068"], "Exploiting a flaw to gain higher privileges"),
    (r"denial of service|\bddos\b|\bdos\b",
     ["T1498", "T1499"], "Degrading availability of a network or endpoint"),
    (r"ransomware|encrypts? files",
     ["T1486"], "Encrypting data to extort the victim"),
    (r"dropper|downloader|downloads? (a )?(malware|payload)",
     ["T1105"], "Transferring attacker tools into the victim environment"),
]


class AttackMapper:
    def __init__(self, index_path):
        self.techniques: dict[str, dict] = {}
        self.available = False
        self._name_tokens: dict[str, set] = {}
        self._desc_tokens: dict[str, set] = {}
        try:
            data = json.loads(Path(index_path).read_text(encoding="utf-8"))
            self.techniques = {t["id"]: t for t in data["techniques"]}
            self.available = True
        except (OSError, ValueError, KeyError) as e:
            print(f"[attack_mapper] could not load {index_path}: {e}", file=sys.stderr)

        for tid, t in self.techniques.items():
            self._name_tokens[tid] = self._tokens(t["name"])
            self._desc_tokens[tid] = self._tokens(t["description"])
        self._rules = [(re.compile(p, re.I), ids, why) for p, ids, why in RULES]

    @staticmethod
    def _tokens(text: str) -> set:
        return {w for w in re.findall(r"[a-z0-9]+", text.lower())
                if len(w) > 2 and w not in STOPWORDS}

    def get(self, technique_id: str):
        return self.techniques.get(technique_id.strip().upper())

    def search(self, query: str, limit: int = 5, min_score: int = 1) -> list[dict]:
        q = self._tokens(query)
        if not q:
            return []
        scored = []
        for tid, t in self.techniques.items():
            score = 3 * len(q & self._name_tokens[tid]) + len(q & self._desc_tokens[tid])
            if score >= min_score:
                scored.append((score, tid))
        scored.sort(key=lambda s: (-s[0], s[1]))
        return [self.techniques[tid] for _, tid in scored[:limit]]

    def map_finding(self, text: str, limit: int = 5) -> list[dict]:
        results, seen = [], set()
        for pattern, ids, why in self._rules:
            if pattern.search(text):
                for tid in ids:
                    t = self.techniques.get(tid)
                    if t and tid not in seen:
                        seen.add(tid)
                        results.append({**t, "basis": "rule", "rationale": why})
        for t in self.search(text, limit, min_score=3):
            if t["id"] not in seen:
                seen.add(t["id"])
                results.append({**t, "basis": "keyword-match",
                                "rationale": "Technique name shares words with the finding text"})
        return results[:limit]
