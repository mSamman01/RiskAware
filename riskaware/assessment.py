"""Runs every control and turns the results into one assessment."""
from datetime import datetime, timezone

from .controls import ALL_CONTROLS
from .controls.base import ERROR, SCORE, ControlResult


def compliance_score(results):
    """Average over automated controls that produced a decision.
    MANUAL and ERROR controls are listed in the report but not scored."""
    scored = [SCORE[r["status"]] for r in results if r["automated"] and r["status"] in SCORE]
    return round(100 * sum(scored) / len(scored), 1) if scored else None


def score_label(score):
    if score is None:
        return "Not assessed"
    return "Compliant" if score >= 90 else "Partially compliant" if score >= 60 else "Non-compliant"


def run_assessment(client, settings):
    results = []
    for control in ALL_CONTROLS:
        try:
            result = control.run(client, settings)
        except Exception as exc:  # one broken check must not stop the others
            result = ControlResult(control.control_id, control.title, ERROR,
                                   f"Check could not run: {exc}")
        results.append(result.to_dict())

    score = compliance_score(results)
    return {
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "source": "Demo data" if settings.demo_mode else settings.wazuh_api_url,
        "lookback_hours": settings.lookback_hours,
        "score": score,
        "score_label": score_label(score),
        "results": results,
    }
