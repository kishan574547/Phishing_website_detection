"""
Phase 6 API Routes: Read-Only Analyst Intelligence Dashboard & Safe Exports.
"""
from fastapi import APIRouter
from fastapi.responses import HTMLResponse, Response

from plus.services.analyst_insights import (
    compute_analyst_insights,
    generate_insights_csv,
    generate_insights_html,
)


router = APIRouter()


@router.get("/analyst-insights")
def analyst_insights_endpoint():
    """Return aggregated threat telemetry read strictly via SQLite ?mode=ro."""
    return compute_analyst_insights()


@router.get("/analyst-insights/export-html", response_class=HTMLResponse)
def export_analyst_insights_html():
    """Return HTML-escaped printable SOC Analyst Intelligence report."""
    insights = compute_analyst_insights()
    return HTMLResponse(
        content=generate_insights_html(insights),
        headers={"Content-Disposition": 'inline; filename="Analyst_Intelligence_Report.html"'},
    )


@router.get("/analyst-insights/export-csv")
def export_analyst_insights_csv():
    """Return formula-safe CSV telemetry export."""
    insights = compute_analyst_insights()
    csv_body = generate_insights_csv(insights)
    return Response(
        content=csv_body,
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="analyst_insights.csv"'},
    )
