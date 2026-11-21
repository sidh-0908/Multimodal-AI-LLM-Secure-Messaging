# Reproducing the 115-file attachment evaluation

Run these PowerShell commands from the repository root using the environment described in [local setup](../../docs/setup.md). The workflow exercises actual attachment upload, receiver analysis and report APIs against a synthetic database. It uses real inference through local Ollama. Supplied files, scripts, macros and archive members are inspected as data and never executed. No hosted inference is used.

These instructions describe a new evaluation and its resumption; they do not assert that an ongoing baseline or final run has finished. For an existing phase, preserve its artifacts and use the resume commands below. Inventory and reference inspection rewrite their outputs, so do not run them over an active evaluation.

## Inventory and freeze references before predictions

```powershell
$datasetPython = '.\backend\venv\Scripts\python.exe'
$datasetArtifacts = '.validation-dataset-115'
& $datasetPython tools/dataset/inventory.py --zip 'C:\path\to\supplied-dataset.zip' --output-dir $datasetArtifacts
& $datasetPython tools/dataset/inspect_expectations.py --dataset-dir $datasetArtifacts
Get-FileHash -Algorithm SHA256 "$datasetArtifacts\manifest.json", "$datasetArtifacts\expected-outcomes.json" | Select-Object Path, Hash | ConvertTo-Json | Set-Content -Encoding UTF8 "$datasetArtifacts\reference-freeze.json"
```

Inventory requires exactly 115 files. It checks archive paths, links, duplicate names, expansion sizes and compression ratios, preserves original names, and records content signatures, declared MIME types, sizes and SHA-256 hashes. Extraction stays under the workspace. The generated artifact directory ignores its contents in Git.

Reference inspection saves bounded static text/OCR and content-derived provisional expectations before comparing predictions. Filenames and directory names are not labels. Preserve the original manifest JSON/CSV, expectations, summary, inspection records and logs before any correction or reinspection. For example, before rerunning inspection:

```powershell
$referenceSnapshot = Join-Path $datasetArtifacts ('references-before-' + (Get-Date -Format 'yyyyMMddTHHmmssfff'))
New-Item -ItemType Directory -Path $referenceSnapshot | Out-Null
Copy-Item -LiteralPath "$datasetArtifacts\manifest.json", "$datasetArtifacts\manifest.csv", "$datasetArtifacts\expected-outcomes.json", "$datasetArtifacts\expectation-summary.json" -Destination $referenceSnapshot
Copy-Item -LiteralPath "$datasetArtifacts\independent-inspection" -Destination $referenceSnapshot -Recurse
```

After prediction work starts, keep the frozen manifest and labels immutable. Record content-only review defects in an optional `reference-review.json` exclusion overlay instead of relabeling. Its required shape is:

```json
{
  "frozen_manifest_sha256": "SHA-256 of manifest.json",
  "frozen_expected_outcomes_sha256": "SHA-256 of expected-outcomes.json",
  "files": {
    "10": {
      "file_number": 10,
      "metric_exclusion": true,
      "frozen_reference_category": "suspicious_content",
      "issue_type": "negation_not_handled",
      "reason": "Content-derived reason, recorded without prediction input."
    }
  }
}
```

The summarizer validates both hashes, file identities and original categories, preserves the labels and reports every exclusion. The current review artifact also retains coverage and corpus metadata, evidence paths and methodological limitations. Review decisions must come from source content, not whether a prediction agrees.

## Preserve baseline source and run the local model

Preserve baseline source before editing the application, then preserve final source after the intended fixes. Both phases run from their own trusted snapshots so later checkout edits cannot change a phase mid-run. Do not overwrite a snapshot referenced by an existing run:

```powershell
function Save-DatasetSource([string]$snapshotDestination) {
    if (Test-Path -LiteralPath $snapshotDestination) { throw 'Reuse the preserved snapshot, or choose a fresh evaluation directory.' }
    foreach ($datasetPackage in @('backend', 'ai_engine')) {
        $snapshotPackage = Join-Path $snapshotDestination $datasetPackage
        New-Item -ItemType Directory -Path $snapshotPackage -Force | Out-Null
        Get-ChildItem -LiteralPath $datasetPackage -Filter '*.py' -File | Copy-Item -Destination $snapshotPackage
    }
}
$baselineSource = Join-Path $datasetArtifacts 'source-baseline'
Save-DatasetSource $baselineSource
```

Have Ollama running locally with the chosen model installed. Use the same model and environment settings for both phases:

```powershell
$env:OLLAMA_HOST = 'http://127.0.0.1:11434'
$env:OLLAMA_MODEL = 'qwen3:4b'
& $datasetPython tools/dataset/runner.py --artifacts $datasetArtifacts --phase baseline --source-root $baselineSource --timeout 720
# After the intended application fixes, preserve and evaluate final source:
$finalSource = Join-Path $datasetArtifacts 'source-final'
Save-DatasetSource $finalSource
& $datasetPython tools/dataset/runner.py --artifacts $datasetArtifacts --phase final --source-root $finalSource --timeout 720
```

Each phase has its own `application.db`, uploads, reports and temporary files under `runs/<phase>/`. Synthetic sender/recipient accounts exercise the in-process FastAPI routes; the real durable receiver worker is then driven synchronously for that file. The live application database is not selected by this harness. Each specimen gets a trusted worker subprocess, SHA-256 verification, a wall-time limit and atomic terminal checkpoints. Loopback-only Ollama host validation rejects remote endpoints.

For a separate smoke phase, use `--phase baseline-smoke --source-root $baselineSource --numbers 25,80`, or `--limit 2` for the first two manifest entries. A subset is not a completed 115-file run. `--manifest` selects an explicit frozen manifest; the default is `<artifacts>/manifest.json`, and specimen bytes are read from `<artifacts>/extracted/`.

## Resume without mixing experiments

```powershell
& $datasetPython tools/dataset/runner.py --artifacts $datasetArtifacts --phase baseline --source-root $baselineSource --timeout 720 --resume
& $datasetPython tools/dataset/runner.py --artifacts $datasetArtifacts --phase final --source-root $finalSource --timeout 720 --resume
```

Existing phases require `--resume`. It preserves existing terminal `result.json` checkpoints, including failures; it does not silently retry them. New runs record exact manifest and application-source hashes plus Python/platform, selected dependency versions and non-secret Ollama/SecureChat environment overrides. Resume rejects changed manifest/source hashes or recorded runtime configuration. Keep the timeout and model settings unchanged; use a new phase for changed experiments. Older artifacts lacking runtime metadata offer weaker provenance and should be identified as such. Model tags can change independently of source, so retain the local model digest when stronger reproducibility is needed.

## Summarize checkpoints and inspect evidence

```powershell
& $datasetPython tools/dataset/summarize.py --artifacts $datasetArtifacts --baseline baseline --final final --report docs/dataset-115-evaluation.md
```

The summary reads saved checkpoints without opening specimens or the database. It writes `comparison-summary.json`, `comparison.csv` and the explicitly requested Markdown report. Missing phases/files, failed workers, mismatched identities, exclusions and abstentions remain visible; running it during execution produces an interim report.

| Artifact | Purpose |
| --- | --- |
| `manifest.json`, `manifest.csv`, `inventory-summary.json` | Original file identity, type/signature and size inventory |
| `expected-outcomes.json`, `expectation-summary.json`, `independent-inspection/` | Frozen provisional references and local extraction evidence |
| `reference-review.json` | Optional hash-bound, exclusion-only reference review |
| `runs/<phase>/run.json`, `manifest.snapshot.json` | Source hashes, settings and run provenance |
| `runs/<phase>/files/NNN/` | Result, worker log, saved assessment, chat/report snapshots, terminal job and model telemetry |
| `runs/<phase>/results.json`, `results.csv` | Per-file phase results |
| `comparison-summary.json`, `comparison.csv` | Coverage, paired outcomes, invariants, latency and heuristic agreement |

Interpret coverage, latency and agreement together. Harness completion is separate from complete extraction, successful model output and a decisive assessment. Inconclusive outcomes are abstentions. Incomplete negative references, unverified native binaries, URL corpora and reviewed reference defects are excluded from agreement denominators. Report those denominators and unresolved files; agreement is not validated malware-detection accuracy.

The supplied set includes **32 disclosed inert plain-text files bearing binary/executable extensions** and **three genuine executable-signature files whose malware status and authenticity were not verified**. Synthetic lures, recorded attack activity and malicious executable behavior represent different evidence scopes. Some documents contain annotations and repeated templates. Reference adapters reuse project parsers, skip some embedded content and bound large corpora; “complete” means complete within the adapter's scope. PDF/package XML reference extraction does not independently OCR every embedded image. These limits prevent broad safety or generalization claims.

Wall time includes cold/warm model loading and machine variation. Nested stage timings overlap and must not be added; worker memory excludes the Ollama server. Confidence values are application evidence scores, not calibrated threat probabilities. Keep partial/error details and inference telemetry alongside aggregate results.
