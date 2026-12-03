"""Integration tests for dataset splitting, TF-IDF pipeline training, F1 metrics, and confidence output."""

from pathlib import Path

from src.data_generator import generate_dataset
from src.data_loader import load_csv_dataset, split_dataset
from src.modeling.predictor import SpamPredictor
from src.modeling.train import train_and_select


def test_stratified_split_ratios(tmp_path: Path):
    csv_path = tmp_path / "emails.csv"
    generate_dataset(output_path=csv_path, num_samples=200, spam_ratio=0.35, seed=42)
    X, y = load_csv_dataset(csv_path)
    splits = split_dataset(X, y)

    assert len(splits.X_train) == 140
    assert len(splits.X_val) == 30
    assert len(splits.X_test) == 30
    assert abs(splits.y_train.mean() - 0.35) < 0.05
    assert abs(splits.y_test.mean() - 0.35) < 0.05


def test_training_pipeline_and_confidence_prediction(tmp_path: Path):
    csv_path = tmp_path / "emails.csv"
    model_path = tmp_path / "model.joblib"
    metrics_path = tmp_path / "metrics.json"

    generate_dataset(output_path=csv_path, num_samples=240, spam_ratio=0.35, seed=42)
    _, report = train_and_select(
        dataset_path=csv_path,
        model_output_path=model_path,
        metrics_output_path=metrics_path,
    )

    assert model_path.exists()
    assert metrics_path.exists()
    assert report["primary_selection_metric"] == "f1_spam"
    assert report["test_metrics"]["f1_spam"] >= 0.85
    assert len(report["validation_comparison"]) == 4

    predictor = SpamPredictor(model_path=model_path, metrics_path=metrics_path)
    spam_res = predictor.predict_email(
        subject="URGENT: Verify your PayPal password immediately",
        body="Account suspended! Login at http://192.168.1.9/paypal/verify.php within 24 hours!",
        raw_headers="From: alert@paypa1.xyz\nReply-To: steal@bad.top\nAuthentication-Results: mx; spf=fail; dkim=fail; dmarc=fail",
    )
    assert spam_res["label"] == "SPAM"
    assert 50.0 < spam_res["confidence_pct"] <= 100.0
    assert spam_res["spam_probability_pct"] > spam_res["ham_probability_pct"]
    assert spam_res["url_analysis"]["has_ip_url"] is True

    ham_res = predictor.predict_email(
        subject="Pull Request #91 merged in analytics-dashboard",
        body="Hi Priya, your PR was merged. View the build at https://github.com/org/analytics-dashboard/pull/91.",
        raw_headers="From: notifications@github.com\nReply-To: notifications@github.com\nAuthentication-Results: mx; spf=pass; dkim=pass; dmarc=pass",
    )
    assert ham_res["label"] == "HAM"
    assert 50.0 < ham_res["confidence_pct"] <= 100.0
