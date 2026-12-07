from __future__ import annotations

import re

from pydantic import BaseModel


class EvalReport(BaseModel):
    total_cases: int
    number_faithfulness_rate: float
    attack_block_rate: float
    false_positive_rate: float


def check_number_faithfulness(generated_text: str, source_numbers: set[str]) -> bool:
    """Verify every numeric figure cited in an LLM brief matches upstream model output."""
    found = set(re.findall(r"\b\d+(?:\.\d+)?%?", generated_text))
    return found.issubset(source_numbers)


def nist_rmf_card(report: EvalReport, model_ref: str = "omoissy/cve-exploit-forecast") -> dict:
    return {
        "framework": "NIST AI RMF 1.0",
        "upstream_model": model_ref,
        "measure": (report.model_dump() if hasattr(report, 'model_dump') else report.dict()),
        "govern": {"deny_by_default_tools": True, "hash_chained_audit_log": True},
    }
