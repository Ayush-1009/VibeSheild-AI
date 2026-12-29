# VibeShield AI — Custom Vibe-Code Eval Suite

10 paired vulnerable vs. fixed mini-applications (20 directories total) covering common AI-generated ("vibe-coded") security issues:

1. `01_supabase_service_role` — Exposed Supabase `service_role` key in frontend (`CWE-798`)
2. `02_django_idor_missing_owner` — Missing `user=request.user` owner scoping (`CWE-639`)
3. `03_express_cors_wildcard` — Express `cors({ origin: "*", credentials: true })` (`CWE-942`)
4. `04_fastapi_cors_allow_all` — FastAPI wildcard CORS with credentials (`CWE-942`)
5. `05_js_dom_xss_innerhtml` — DOM XSS via `innerHTML` assignment (`CWE-79`)
6. `06_flask_debug_true` — Hardcoded `debug=True` (`CWE-489`)
7. `07_leaked_api_secret_env` — Hardcoded API credential vs. env var (`CWE-798`, synthetic non-real string)
8. `08_placeholder_secret_fp` — Real-format token vs. obvious placeholder in `examples/` (`CWE-798`)
9. `09_slopsquatting_npm` — Unregistered AI-hallucinated npm package vs. legitimate packages (`CWE-829`)
10. `10_slopsquatting_pypi` — Unregistered PyPI package (`litestar-websocket`, from dataset) vs. legitimate packages (`CWE-829`)

Run the benchmark suite from the repository root:

```powershell
python benchmarks/run_benchmarks.py
```

Latest real results: [../results/benchmark_summary.md](../results/benchmark_summary.md) and [../results/benchmark_results.json](../results/benchmark_results.json).
