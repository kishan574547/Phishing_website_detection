"""
Phase 5a: Social Engineering Awareness Trainer Service.
Serves 15 randomized synthetic quiz items (URL, SMS, Email), grades submissions,
highlights red flags + attacker goals, identifies weakest category, and stores
scores strictly in plus/plus_data.db.
"""
import json
import random
import uuid
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

from plus.config_plus import PLUS_DATA_DIR
from plus.db_plus import fetch_trainer_history, save_trainer_attempt


QUIZ_PATH: Path = PLUS_DATA_DIR / "trainer_quiz.json"


@lru_cache(maxsize=1)
def _load_quiz_bank() -> List[Dict[str, Any]]:
    with open(QUIZ_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def generate_trainer_quiz(count: int = 15, seed: Optional[int] = None) -> List[Dict[str, Any]]:
    """Return 15 randomized synthetic items without revealing answers."""
    bank = list(_load_quiz_bank())
    rng = random.Random(seed)
    rng.shuffle(bank)
    selected = bank[: min(count, len(bank))]
    return [
        {
            "id": item["id"],
            "channel": item["channel"],
            "category": item["category"],
            "prompt_text": item["prompt_text"],
        }
        for item in selected
    ]


def grade_trainer_submission(
    answers: List[Dict[str, Any]],
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Grade submitted answers, compute weakest category, and store results ONLY in plus_data.db.
    """
    if not answers:
        raise ValueError("At least one quiz answer must be submitted.")

    bank_map = {item["id"]: item for item in _load_quiz_bank()}
    reviews: List[Dict[str, Any]] = []
    cat_stats: Dict[str, Dict[str, int]] = {}
    correct_count = 0

    for ans in answers:
        item_id = ans.get("item_id")
        guessed = bool(ans.get("guessed_phishing"))
        item = bank_map.get(item_id)
        if not item:
            raise ValueError(f"Unknown quiz item id: {item_id}")

        is_correct = guessed == bool(item["is_phishing"])
        if is_correct:
            correct_count += 1

        cat = item["category"]
        if cat not in cat_stats:
            cat_stats[cat] = {"total": 0, "correct": 0}
        cat_stats[cat]["total"] += 1
        if is_correct:
            cat_stats[cat]["correct"] += 1

        reviews.append(
            {
                "id": item["id"],
                "channel": item["channel"],
                "category": cat,
                "prompt_text": item["prompt_text"],
                "guessed_phishing": guessed,
                "is_phishing": bool(item["is_phishing"]),
                "real_verdict": item["real_verdict"],
                "user_correct": is_correct,
                "red_flags": item["red_flags"],
                "attacker_goal": item["attacker_goal"],
            }
        )

    total = len(reviews)
    score_pct = round((correct_count / total) * 100.0, 1) if total else 0.0

    category_breakdown = []
    for cat, stats in cat_stats.items():
        acc = round((stats["correct"] / stats["total"]) * 100.0, 1) if stats["total"] else 0.0
        category_breakdown.append(
            {
                "category": cat,
                "total": stats["total"],
                "correct": stats["correct"],
                "accuracy_pct": acc,
            }
        )
    category_breakdown.sort(key=lambda c: (c["accuracy_pct"], -c["total"]))

    weakest_category = (
        category_breakdown[0]["category"]
        if category_breakdown and category_breakdown[0]["accuracy_pct"] < 100.0
        else "None (100% Mastery)"
    )

    session_id = uuid.uuid4().hex[:12]
    attempt_id = save_trainer_attempt(
        session_id=session_id,
        total_questions=total,
        correct_count=correct_count,
        score_pct=score_pct,
        weakest_category=weakest_category,
        breakdown_json=json.dumps(category_breakdown),
        db_path=db_path,
    )

    return {
        "attempt_id": attempt_id,
        "session_id": session_id,
        "total_questions": total,
        "correct_count": correct_count,
        "score_pct": score_pct,
        "weakest_category": weakest_category,
        "category_breakdown": category_breakdown,
        "reviews": reviews,
    }


def get_trainer_attempts(limit: int = 20, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Retrieve stored training scores from plus_data.db."""
    rows = fetch_trainer_history(limit=limit, db_path=db_path)
    for r in rows:
        try:
            r["breakdown"] = json.loads(r.pop("breakdown_json", "[]"))
        except Exception:
            r["breakdown"] = []
    return rows
