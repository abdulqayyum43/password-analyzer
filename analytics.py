from collections import defaultdict
from datetime import datetime, UTC


class UsageTracker:
    def __init__(self):
        # key -> list of {"ts": datetime, "score": int, "length_bucket": str, "hibp_checked": bool}
        self._usage: dict[str, list[dict]] = defaultdict(list)

    def record(self, api_key: str, score: int, password_length: int, hibp_checked: bool):
        bucket = self._length_bucket(password_length)
        self._usage[api_key].append({
            "ts": datetime.now(UTC).isoformat(),
            "score": score,
            "length_bucket": bucket,
            "hibp_checked": hibp_checked,
        })

    def get_stats(self, api_key: str) -> dict:
        records = self._usage.get(api_key, [])
        if not records:
            return {
                "total_requests": 0,
                "avg_score": None,
                "score_distribution": {},
                "hibp_checked_count": 0,
                "length_distribution": {},
                "last_used": None,
            }

        scores = [r["score"] for r in records]
        avg_score = round(sum(scores) / len(scores), 1)

        score_dist = {"Very Weak": 0, "Weak": 0, "Fair": 0, "Strong": 0, "Very Strong": 0}
        for s in scores:
            score_dist[self._score_label(s)] += 1

        length_dist: dict[str, int] = defaultdict(int)
        for r in records:
            length_dist[r["length_bucket"]] += 1

        return {
            "total_requests": len(records),
            "avg_score": avg_score,
            "score_distribution": score_dist,
            "hibp_checked_count": sum(1 for r in records if r["hibp_checked"]),
            "length_distribution": dict(length_dist),
            "last_used": records[-1]["ts"],
        }

    def get_all_stats(self) -> dict:
        return {key: self.get_stats(key) for key in self._usage}

    @staticmethod
    def _length_bucket(length: int) -> str:
        if length < 8:
            return "<8"
        if length < 12:
            return "8-11"
        if length < 16:
            return "12-15"
        if length < 20:
            return "16-19"
        return "20+"

    @staticmethod
    def _score_label(score: int) -> str:
        if score < 20:
            return "Very Weak"
        if score < 40:
            return "Weak"
        if score < 60:
            return "Fair"
        if score < 80:
            return "Strong"
        return "Very Strong"
