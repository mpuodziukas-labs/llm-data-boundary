#!/bin/bash
# Planted-failure demo for the README first screen: runs on a scratch copy or a temp file,
# never edits the tree. Expected exit code: 1.
python3 boundary.py decide cases/aws_key_to_training_deny/request.json --registry cases/aws_key_to_training_deny/registry.json --log "${TMPDIR:-/tmp}/boundary-demo.jsonl" --now 2026-11-01
