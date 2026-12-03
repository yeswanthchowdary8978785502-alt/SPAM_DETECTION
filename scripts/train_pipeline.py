"""CLI entry point to generate dataset (if needed), split, train, evaluate, and save artifacts."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.config import DEFAULT_DATASET_PATH
from src.data_generator import generate_dataset
from src.modeling.train import train_and_select


def main() -> None:
    parser = argparse.ArgumentParser(description="Train Email Spam Detection NLP Pipeline")
    parser.add_argument(
        "--dataset",
        type=Path,
        default=DEFAULT_DATASET_PATH,
        help="Path to CSV dataset (generates starter dataset if missing)",
    )
    parser.add_argument(
        "--regenerate",
        action="store_true",
        help="Force regenerate the starter synthetic dataset before training",
    )
    args = parser.parse_args()

    if args.regenerate or not args.dataset.exists():
        print(f"Generating starter dataset at {args.dataset}...")
        generate_dataset(output_path=args.dataset)

    print(f"Training and comparing models on {args.dataset}...")
    _, report = train_and_select(dataset_path=args.dataset)

    print("\n=== Dataset Split ===")
    splits = report["dataset"]["splits"]
    print(f"Total: {report['dataset']['total_samples']} | Train: {splits['train']} | Val: {splits['validation']} | Test: {splits['test']}")

    print("\n=== Validation Comparison (Selected by Spam F1-Score) ===")
    for model_name, m in report["validation_comparison"].items():
        marker = " *SELECTED*" if model_name == report["best_model"] else ""
        print(
            f"{model_name:22s} | F1(Spam): {m['f1_spam']:.4f} | Precision: {m['precision_spam']:.4f} "
            f"| Recall: {m['recall_spam']:.4f} | PR-AUC: {m['pr_auc']:.4f} | ROC-AUC: {m['roc_auc']:.4f}{marker}"
        )

    tm = report["test_metrics"]
    print(f"\n=== Final Held-Out Test Metrics ({report['best_model']}) ===")
    print(
        f"F1(Spam): {tm['f1_spam']:.4f} | F1(Macro): {tm['f1_macro']:.4f} "
        f"| Precision: {tm['precision_spam']:.4f} | Recall: {tm['recall_spam']:.4f} "
        f"| PR-AUC: {tm['pr_auc']:.4f} | ROC-AUC: {tm['roc_auc']:.4f}"
    )
    print(f"Confusion Matrix: {tm['confusion_matrix']}")


if __name__ == "__main__":
    main()
