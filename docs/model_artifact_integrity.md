# SentinelAI — Model Artifact Baseline & Cryptographic Integrity

**Policy**: Production Model Freeze  
**Status**: Authoritative Final Baseline  
**Verification Date**: September 2026  

---

## 1. Cryptographic Baseline Checksums

To guarantee reproducibility and ensure that the machine learning models have not been modified, replaced, or retrained during hardening, the following SHA-256 cryptographic hashes serve as the immutable baseline:

| Artifact Path | SHA-256 Cryptographic Hash | Size | Description |
| :--- | :--- | :--- | :--- |
| `models/isolation_forest_primary.joblib` | `8fa9383c173f6ba563a07abec769a0bda484ca35b2e9374cf14d3781aa85fbfd` | ~4.7 MB | Trained Scikit-Learn Isolation Forest model ensemble (200 trees) |
| `models/scaler.joblib` | `08f1e1264165b7d519f3f2606e65977f0dd641989f7372c28acff12078ddf140` | ~1.4 KB | Trained Scikit-Learn RobustScaler preprocessor |
| `models/model_metadata.json` | `d694b3d3fb6ea0bb47e883ba26374cd59b310dca9ad099128d942a0fa87517d1` | ~980 B | Hyperparameters, training metrics, and feature list definition |

---

## 2. Integrity Verification Procedure

Examiners and developers can independently verify the cryptographic integrity of the production artifacts using standard terminal utilities:

```bash
# macOS / Linux verification
shasum -a 256 models/isolation_forest_primary.joblib models/scaler.joblib models/model_metadata.json
```

Expected output:
```
8fa9383c173f6ba563a07abec769a0bda484ca35b2e9374cf14d3781aa85fbfd  models/isolation_forest_primary.joblib
08f1e1264165b7d519f3f2606e65977f0dd641989f7372c28acff12078ddf140  models/scaler.joblib
d694b3d3fb6ea0bb47e883ba26374cd59b310dca9ad099128d942a0fa87517d1  models/model_metadata.json
```

Automated verification is also performed as part of the regression test suite in:
`tests/test_phase15_hardening.py::test_5_model_artifact_sha256_checksums`

---

## 3. Boundary & Non-Retraining Commitments

1. **No Weight Replacement**: The weights and internal decision boundaries of `isolation_forest_primary.joblib` must remain untouched.
2. **Feature Schema Freezing**: The model strictly expects the exact 20 features configured during initial training.
3. **No Target Leakage**: Retraining with leaked intent features (`job_search_visits`, `cloud_storage_visits`) is strictly forbidden.
4. **Historical `.pkl` References**: Any legacy references to `.pkl` or alternate file names in obsolete notes are superseded by these authoritative `.joblib` artifacts.
