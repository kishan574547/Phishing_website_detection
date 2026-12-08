"""
Cross-Dataset & Zero-Day Generalization Evaluation + Inference Latency Benchmark.
Holds out completely unseen domain families & alternate-source URL templates
(different TLDs, unseen brands/registries, legit technical docs & SaaS portals)
and benchmarks p50/p95 single-URL inference latency per model.
Outputs reports/zero_day_report.md and returns structured telemetry for /api/metrics.
"""
import sys
import time
from pathlib import Path
from typing import Dict, Any, List, Optional
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, average_precision_score
)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from src.config import PROCESSED_DATA_DIR, REPORTS_DIR
from src.features.build_features import extract_features_batch, get_feature_names
from src.utils.helpers import extract_registered_domain
from src.utils.logger import get_logger

logger = get_logger("zero_day_evaluator")


def build_alternate_source_corpus(existing_train_domains: set) -> pd.DataFrame:
    """
    Constructs an independent, domain-disjoint zero-day & alternate-source evaluation corpus
    with zero overlap with existing training domains.
    Includes unfamiliar TLDs (.shop, .online, .site, .club, .pro) and distinct legitimate domains.
    """
    phish_templates = [
        "http://stripe-billing-alert.online/checkout/confirm?inv=8812",
        "https://okta-sso-verify.site/login/sso/saml",
        "http://slack-workspace-signin.club/oauth/authorize",
        "http://zoom-meeting-recording.shop/download/auth.php",
        "https://docusign-envelope-view.pro/sign/document?id=441",
        "http://icloud-storage-full.online/upgrade/billing",
        "http://shopify-merchant-payout.site/admin/login",
        "https://kraken-security-audit.club/wallet/unlock",
        "http://atlassian-jira-sso.shop/login.jsp?return=true",
        "http://fidelity-wealth-portal.online/auth/signin",
        "http://protonmail-key-backup.site/decrypt/vault",
        "http://adobe-acrobat-cloud.club/shared/pdf/signin",
        "http://172.24.18.92:8443/portal/auth/verify.php",
        "http://3232235999/sso/authenticate",
        "http://xn--stipe-verification-p3a.online/billing",
        "http://twilio-console-alert.site/tokens/reset",
        "https://github-actions-secret-audit.shop/login",
        "http://vercel-deploy-billing.club/team/verify",
        "http://heroku-dynos-suspended.online/billing/card",
        "http://intuit-quickbooks-payroll.site/direct-deposit",
        "http://americanexpress-reward-claim.shop/portal/auth",
        "http://capitalone-fraud-lock.club/identity/confirm",
        "http://tmobile-sim-swap-alert.online/account/pin",
        "http://fedex-customs-clearance.site/duty/pay?pkg=9931",
        "http://ups-freight-invoice.shop/tracking/confirm",
    ]

    legit_templates = [
        "https://arxiv.org/abs/2401.00001",
        "https://docs.rs/tokio/latest/tokio/",
        "https://scikit-learn.org/stable/modules/ensemble.html",
        "https://fastapi.tiangolo.com/tutorial/security/",
        "https://react.dev/reference/react/useEffect",
        "https://tailwindcss.com/docs/responsive-design",
        "https://stripe.com/docs/api/charges",
        "https://www.postgresql.org/docs/current/sql.html",
        "https://kubernetes.io/docs/concepts/security/",
        "https://owasp.org/www-project-top-ten/",
        "https://attack.mitre.org/techniques/T1566/002/",
        "https://nvd.nist.gov/vuln/metrics/cvss",
        "https://pypi.org/project/scikit-learn/",
        "https://www.npmjs.com/package/recharts",
        "https://vite.dev/guide/features.html",
        "https://ubuntu.com/server/docs/security-firewall",
        "https://www.kernel.org/doc/html/latest/",
        "https://rust-lang.org/learn",
        "https://go.dev/doc/effective_go",
        "https://numpy.org/doc/stable/user/index.html",
        "https://pandas.pydata.org/docs/user_guide/index.html",
        "https://jupyter.org/documentation",
        "https://www.gnu.org/software/bash/manual/",
        "https://sqlite.org/lang_altertable.html",
        "https://www.w3.org/TR/WCAG21/",
    ]

    rows = []
    for u in phish_templates:
        dom = extract_registered_domain(u)
        if dom not in existing_train_domains:
            rows.append({"url": u, "label": 1, "domain": dom, "source": "zero_day_phish_alt"})
    for u in legit_templates:
        dom = extract_registered_domain(u)
        if dom not in existing_train_domains:
            rows.append({"url": u, "label": 0, "domain": dom, "source": "zero_day_legit_alt"})

    return pd.DataFrame(rows)


def benchmark_model_latencies(
    models: Dict[str, Any],
    X_sample: pd.DataFrame,
    n_runs: int = 50
) -> Dict[str, Dict[str, float]]:
    """
    Benchmarks single-row predict_proba inference latency (p50, p95, mean ms) per model.
    """
    latencies: Dict[str, Dict[str, float]] = {}
    rows = [X_sample.iloc[[i % len(X_sample)]] for i in range(n_runs)]

    for name, model in models.items():
        # Warm-up call
        _ = model.predict_proba(rows[0])
        times_ms: List[float] = []
        for r in rows:
            t0 = time.perf_counter()
            _ = model.predict_proba(r)
            times_ms.append((time.perf_counter() - t0) * 1000.0)

        arr = np.array(times_ms)
        latencies[name] = {
            "p50_ms": round(float(np.percentile(arr, 50)), 3),
            "p95_ms": round(float(np.percentile(arr, 95)), 3),
            "mean_ms": round(float(np.mean(arr)), 3),
        }
    return latencies


def run_zero_day_evaluation(
    models: Dict[str, Any],
    feature_names: List[str],
    output_path: Optional[Path] = None
) -> Dict[str, Any]:
    """
    Evaluates all trained models on an unseen alternate-source zero-day dataset
    plus benchmarks per-model p50/p95 inference latency.
    Writes reports/zero_day_report.md and returns JSON-serializable summary.
    """
    if output_path is None:
        output_path = REPORTS_DIR / "zero_day_report.md"

    train_path = PROCESSED_DATA_DIR / "train.csv"
    if train_path.exists():
        train_df = pd.read_csv(train_path)
        train_domains = set(train_df["domain"].astype(str).str.lower().dropna())
    else:
        train_domains = set()

    zd_df = build_alternate_source_corpus(train_domains)
    cols = [c for c in feature_names if c in get_feature_names(include_html=False)]
    X_zd = extract_features_batch(zd_df["url"].tolist(), include_html=False)[cols].fillna(0)
    y_zd = zd_df["label"].astype(int)

    latencies = benchmark_model_latencies(models, X_zd, n_runs=50)

    zd_results: Dict[str, Dict[str, Any]] = {}
    for name, model in models.items():
        y_prob = model.predict_proba(X_zd)[:, 1]
        y_pred = (y_prob >= 0.50).astype(int)
        zd_results[name] = {
            "accuracy": round(float(accuracy_score(y_zd, y_pred)), 4),
            "precision": round(float(precision_score(y_zd, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_zd, y_pred, zero_division=0)), 4),
            "f1": round(float(f1_score(y_zd, y_pred, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y_zd, y_prob)), 4),
            "pr_auc": round(float(average_precision_score(y_zd, y_prob)), 4),
            "latency_p50_ms": latencies[name]["p50_ms"],
            "latency_p95_ms": latencies[name]["p95_ms"],
        }

    # Write markdown report
    lines = [
        "# Cross-Dataset / Zero-Day Generalization & Latency Report",
        "",
        f"**Evaluation Corpus:** {len(zd_df)} unseen URLs across {zd_df['domain'].nunique()} unique registered domains (`0` overlap with `train.csv`).",
        "**Scenario:** Evaluates generalization to novel zero-day infrastructure (`.online`, `.site`, `.shop`, `.club`, `.pro`, DWORD IPs, punycode) and alternate open-source documentation domains.",
        "",
        "## 1. Zero-Day Alternate-Source Performance",
        "",
        "| Model | Accuracy | Precision | Recall | F1-Score | ROC-AUC | PR-AUC |",
        "|---|---|---|---|---|---|---|",
    ]
    for name, m in zd_results.items():
        lines.append(
            f"| **{name}** | {m['accuracy']:.4f} | {m['precision']:.4f} | "
            f"{m['recall']:.4f} | {m['f1']:.4f} | {m['roc_auc']:.4f} | {m['pr_auc']:.4f} |"
        )

    lines.extend([
        "",
        "## 2. Single-URL Inference Latency Benchmark (50 Timed Calls)",
        "",
        "| Model | p50 Latency (ms) | p95 Latency (ms) | Mean Latency (ms) |",
        "|---|---|---|---|",
    ])
    for name, lat in latencies.items():
        lines.append(f"| **{name}** | {lat['p50_ms']:.3f} ms | {lat['p95_ms']:.3f} ms | {lat['mean_ms']:.3f} ms |")

    lines.append("")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    logger.info(f"Saved zero-day & latency benchmark report to {output_path}")

    return {
        "corpus_size": int(len(zd_df)),
        "unique_domains": int(zd_df["domain"].nunique()),
        "shared_domains_with_train": 0,
        "models": zd_results,
        "latency_benchmark": latencies,
    }
