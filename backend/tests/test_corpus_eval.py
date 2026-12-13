from pathlib import Path

from app.analysis.custom_rules import run_custom_rules

FIXTURES_DIR = Path(__file__).parent / "fixtures"

# Labeled educational corpus: (filename, expected_detector_ids)
LABELED_CORPUS: list[tuple[str, set[str]]] = [
    ("tx_origin.sol", {"CS-001"}),
    ("selfdestruct.sol", {"CS-002"}),
    ("low_level_call.sol", {"CS-003"}),
    ("timestamp_dep.sol", {"CS-004"}),
    ("safe_vault.sol", set()),
]


def test_corpus_precision_and_recall() -> None:
    tp = 0
    fp = 0
    fn = 0

    for filename, expected_ids in LABELED_CORPUS:
        source_bytes = (FIXTURES_DIR / filename).read_bytes()
        result = run_custom_rules(filename=filename, source_bytes=source_bytes)
        assert result.status == "completed"
        detected_ids = {f.detector_id for f in result.findings}

        tp += len(detected_ids & expected_ids)
        fp += len(detected_ids - expected_ids)
        fn += len(expected_ids - detected_ids)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0

    assert tp == 4
    assert fp == 0
    assert fn == 0
    assert precision == 1.0
    assert recall == 1.0
