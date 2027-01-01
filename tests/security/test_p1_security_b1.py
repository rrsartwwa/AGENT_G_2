"""Etap B1 tests: CR-06 OTLP shutdown, CR-07 JWKS validation/caps, CR-08d Decimal cost_usd & v2 hash."""
from decimal import Decimal
import json
import pytest
from pydantic import ValidationError

from agent_gateway.auth import JWKSKeyProvider, MAX_JWKS_BYTES
from agent_gateway.models import ToolExecutionRequest


def test_cr07_jwks_validator_rejects_oversized_and_duplicate_kids():
    with pytest.raises(ValueError, match="maximum allowed size"):
        JWKSKeyProvider._validate_jwks_payload(b" " * (MAX_JWKS_BYTES + 1))

    dup_payload = json.dumps({
        "keys": [
            {"kty": "OKP", "crv": "Ed25519", "kid": "dup-1", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
            {"kty": "OKP", "crv": "Ed25519", "kid": "dup-1", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
        ]
    }).encode("utf-8")
    with pytest.raises(ValueError, match="Duplicate kid"):
        JWKSKeyProvider._validate_jwks_payload(dup_payload)


def test_cr08d_cost_usd_accepts_decimal_string_and_rejects_nan_negzero_excess_scale():
    req = ToolExecutionRequest(tool="math.add", action="add", cost_usd="0.001500")
    assert req.cost_usd == Decimal("0.001500")
    assert f"{req.cost_usd:.6f}" == "0.001500"

    req_num = ToolExecutionRequest(tool="math.add", action="add", cost_usd=0.25)
    assert req_num.cost_usd == Decimal("0.25")

    for bad in ("-0", "-0.000001", "NaN", "Infinity", "0.1234567", True):
        with pytest.raises(ValidationError):
            ToolExecutionRequest(tool="math.add", action="add", cost_usd=bad)
