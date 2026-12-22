#!/usr/bin/env python3
"""Validate CycloneDX BOM files against the official 1.6 JSON schema (strict).
pip install "cyclonedx-python-lib[json-validation]"
usage: scripts/validate-bom.py bom.json [more.json ...]"""
import sys
from cyclonedx.validation.json import JsonStrictValidator
from cyclonedx.schema import SchemaVersion
v = JsonStrictValidator(SchemaVersion.V1_6)
rc = 0
for f in sys.argv[1:]:
    err = v.validate_str(open(f, encoding="utf-8").read())
    print(f"{f}: {'VALID' if err is None else 'INVALID: ' + str(err)}")
    rc |= err is not None
sys.exit(rc)
