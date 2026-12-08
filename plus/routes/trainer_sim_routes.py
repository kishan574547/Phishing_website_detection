"""
Phase 5 API Routes: Awareness Trainer & Defensive Attack Simulator.
"""
from typing import List, Optional
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from plus.services.simulator import run_live_attack_simulation
from plus.services.trainer import (
    generate_trainer_quiz,
    get_trainer_attempts,
    grade_trainer_submission,
)


router = APIRouter()


class AnswerSubmissionItem(BaseModel):
    item_id: str = Field(..., min_length=1, max_length=32)
    guessed_phishing: bool


class TrainerSubmitRequest(BaseModel):
    answers: List[AnswerSubmissionItem] = Field(..., min_length=1, max_length=30)


class SimulateAttackRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048, description="Base legitimate or brand URL to mutate offline")


@router.get("/trainer/quiz")
def get_trainer_quiz(seed: Optional[int] = Query(None)):
    """Return 15 randomized synthetic quiz items (URLs, SMS, email snippets)."""
    items = generate_trainer_quiz(count=15, seed=seed)
    return {"count": len(items), "items": items}


@router.post("/trainer/submit")
def submit_trainer_quiz(payload: TrainerSubmitRequest):
    """Grade user answers, highlight red flags + attacker goals, and save score in plus_data.db."""
    try:
        return grade_trainer_submission([a.model_dump() for a in payload.answers])
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to grade trainer quiz: {exc}")


@router.get("/trainer/history")
def get_trainer_history_endpoint(limit: int = Query(15, ge=1, le=50)):
    """Return stored awareness trainer session scores from plus_data.db."""
    attempts = get_trainer_attempts(limit=limit)
    return {"count": len(attempts), "attempts": attempts}


@router.post("/simulate-attack")
def simulate_attack_endpoint(payload: SimulateAttackRequest):
    """Apply string-level adversarial mutations live and compute detector evasion rate."""
    try:
        return run_live_attack_simulation(payload.url)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Attack simulation failed: {exc}")
