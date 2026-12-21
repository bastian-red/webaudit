"""Precision/recall gate for every checks/* module against a seeded synthetic corpus.

Run with ``python -m evals.run_checks``. Exits non-zero (CI-gateable) if any
category's precision or recall falls under threshold. Per-case results are
written to evals/corpus/dataset.jsonl for inspection.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from checks import cookies, exposure, forms, headers
from evals.corpus import (
    generate_cookie_cases,
    generate_exposure_cases,
    generate_form_cases,
    generate_header_cases,
)

CATEGORIES = {
    "headers": (headers.check, generate_header_cases),
    "cookies": (cookies.check, generate_cookie_cases),
    "forms": (forms.check, generate_form_cases),
    "exposure": (exposure.check, generate_exposure_cases),
}


def run_category(name: str, check_fn, generator, seed: int, n: int) -> list[dict]:
    records = []
    for page, is_secure in generator(seed, n):
        expected_flagged = not is_secure
        findings = check_fn(page)
        predicted_flagged = bool(findings)
        records.append(
            {
                "category": name,
                "url": page.url,
                "expected_flagged": expected_flagged,
                "predicted_flagged": predicted_flagged,
                "finding_ids": [f.check_id for f in findings],
            }
        )
    return records


def _confusion(records: list[dict]) -> dict:
    tp = sum(1 for r in records if r["expected_flagged"] and r["predicted_flagged"])
    fp = sum(1 for r in records if not r["expected_flagged"] and r["predicted_flagged"])
    tn = sum(1 for r in records if not r["expected_flagged"] and not r["predicted_flagged"])
    fn = sum(1 for r in records if r["expected_flagged"] and not r["predicted_flagged"])
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run precision/recall gate for webaudit's check modules."
    )
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--n", type=int, default=200, help="Synthetic cases per category.")
    parser.add_argument("--precision", type=float, default=0.98)
    parser.add_argument("--recall", type=float, default=0.98)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    out_dir = Path(__file__).parent / "corpus"
    out_dir.mkdir(exist_ok=True)
    dataset_path = out_dir / "dataset.jsonl"

    all_records: list[dict] = []
    metrics: dict[str, dict] = {}
    passed = True

    for name, (check_fn, generator) in CATEGORIES.items():
        records = run_category(name, check_fn, generator, args.seed, args.n)
        all_records.extend(records)
        conf = _confusion(records)
        category_pass = conf["precision"] >= args.precision and conf["recall"] >= args.recall
        conf["pass"] = category_pass
        metrics[name] = conf
        passed = passed and category_pass

    with dataset_path.open("w") as fh:
        for record in all_records:
            fh.write(json.dumps(record) + "\n")

    print(json.dumps(metrics, indent=2))
    print(f"dataset written to {dataset_path}")
    print("PASS" if passed else "FAIL")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
