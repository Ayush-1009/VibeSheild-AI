# VibeShield AI — Phase 8 Real Benchmark Summary

Generated: `2026-12-28T10:52:38.407771+00:00`

## Custom Vibe-Code Eval Suite (10 Paired Vulnerable vs. Fixed Mini-Apps)

| Engine | TP | FP | TN | FN | Accuracy | Precision | Recall | F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Raw Semgrep CE (custom rules) | 6 | 0 | 10 | 4 | 80.0% | 100.0% | 60.0% | 75.0% |
| **VibeShield AI Pipeline** (Semgrep + Gitleaks + Slopsquatting + ML Triage) | 10 | 0 | 10 | 0 | 100.0% | 100.0% | 100.0% | **100.0%** |

## Per-Case Breakdown

| Pair | Variant | Expected | Semgrep | Gitleaks | Unreg. Deps | Active After Triage | Suppressed FP |
| :--- | :--- | :---: | ---: | ---: | ---: | ---: | ---: |
| `01_supabase_service_role` | vulnerable | Vuln | 2 | 0 | 0 | 2 | 0 |
| `01_supabase_service_role` | fixed | Fixed | 0 | 0 | 0 | 0 | 0 |
| `02_django_idor_missing_owner` | vulnerable | Vuln | 1 | 0 | 0 | 1 | 0 |
| `02_django_idor_missing_owner` | fixed | Fixed | 0 | 0 | 0 | 0 | 0 |
| `03_express_cors_wildcard` | vulnerable | Vuln | 1 | 0 | 0 | 1 | 0 |
| `03_express_cors_wildcard` | fixed | Fixed | 0 | 0 | 0 | 0 | 0 |
| `04_fastapi_cors_allow_all` | vulnerable | Vuln | 1 | 0 | 0 | 1 | 0 |
| `04_fastapi_cors_allow_all` | fixed | Fixed | 0 | 0 | 0 | 0 | 0 |
| `05_js_dom_xss_innerhtml` | vulnerable | Vuln | 1 | 0 | 0 | 1 | 0 |
| `05_js_dom_xss_innerhtml` | fixed | Fixed | 0 | 0 | 0 | 0 | 0 |
| `06_flask_debug_true` | vulnerable | Vuln | 1 | 0 | 0 | 1 | 0 |
| `06_flask_debug_true` | fixed | Fixed | 0 | 0 | 0 | 0 | 0 |
| `07_leaked_api_secret_env` | vulnerable | Vuln | 0 | 1 | 0 | 1 | 0 |
| `07_leaked_api_secret_env` | fixed | Fixed | 0 | 0 | 0 | 0 | 0 |
| `08_placeholder_secret_fp` | vulnerable | Vuln | 0 | 1 | 0 | 1 | 0 |
| `08_placeholder_secret_fp` | fixed | Fixed | 0 | 0 | 0 | 0 | 0 |
| `09_slopsquatting_npm` | vulnerable | Vuln | 0 | 0 | 1 | 1 | 0 |
| `09_slopsquatting_npm` | fixed | Fixed | 0 | 0 | 0 | 0 | 0 |
| `10_slopsquatting_pypi` | vulnerable | Vuln | 0 | 0 | 1 | 1 | 0 |
| `10_slopsquatting_pypi` | fixed | Fixed | 0 | 0 | 0 | 0 | 0 |

## Note on External OWASP BenchmarkPython

Not executed in this run (external repo not cloned locally).
