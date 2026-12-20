"""End-to-end over the synthetic corpus: every planted secret covered by
opaque fill (+margin), re-OCR of the output leaks nothing, clean images stay
clean, dimensions preserved."""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from tools import eval_corpus  # noqa: E402


@pytest.fixture(scope="module")
def results(tmp_path_factory):
    return eval_corpus.evaluate(os.path.join(ROOT, "corpus"), str(tmp_path_factory.mktemp("eval")))


def test_corpus_size_and_rule_coverage():
    man = json.load(open(os.path.join(ROOT, "corpus", "manifest.json")))
    assert 20 <= len(man["images"]) <= 30
    cats = {s["category"] for m in man["images"] for s in m["secrets"]}
    assert cats >= {"api_key", "assignment", "email", "phone", "card", "private_key", "internal_host", "high_entropy"}
    for i in man["images"]:
        assert os.path.exists(os.path.join(ROOT, "corpus", i["file"]))


def test_every_secret_covered(results):
    missed = [(r["file"], s) for r in results for s in r["secrets"] if not s["covered"]]
    assert missed == []


def test_reocr_finds_no_planted_secret(results):
    assert [(r["file"], r["leaks"]) for r in results if r["leaks"]] == []


def test_clean_images_stay_clean(results):
    for r in results:
        if r["expect_clean"]:
            assert r["status"] == "clean", r["file"]


def test_dimensions_preserved(results):
    assert all(r["same_size"] for r in results)
