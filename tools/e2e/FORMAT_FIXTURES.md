# Synthetic file fixtures

`generate_multimodal_fixtures.py` creates 32 synthetic files: one routine example and one credential-request example for PDF, TXT, DOC, DOCX, ODT, RTF, XLS, XLSX, CSV, PPT, PPTX, PNG, JPG, JPEG, LOG and ZIP. LOG fixtures instead contain routine events or supported recorded security alerts, preserving the distinction between historical observations and a sender's request. ZIP fixtures contain one text member. No fixture contains real credentials, a live malicious URL, executable code or a macro.

From the repository root on Windows:

```powershell
backend/venv/Scripts/python.exe -m pip install -r backend/requirements-test.txt
backend/venv/Scripts/python.exe tools/e2e/generate_multimodal_fixtures.py --output .validation-format-run --verify
```

Use the existing Python environment and installed Tesseract executable. Test-only `xlwt`, declared in `backend/requirements-test.txt`, writes genuine legacy XLS files. The development harness reuses existing regression fixture builders for genuine OLE DOC/PPT and OpenDocument files; it does not invoke Office or execute embedded content. Raster text uses the Arial font installed with Windows.

The output directory must be new or empty. A populated directory is refused, so a live verification's source hashes cannot change accidentally. The harness writes `fixture-manifest.json` with source paths, scenario labels and SHA-256 hashes. `--verify` additionally runs real parsers, Tesseract and deterministic cross-evidence verification, checks source immutability/non-execution, and writes `parser-matrix-results.json`. Without `--verify`, it generates files and the manifest only.

This command never calls Ollama and never claims model or API integration. Feed the manifest into the live HTTP/model workflow separately. Parser success for these bounded fixtures does not establish unrestricted format coverage or file safety; encrypted, malformed, oversized and embedded-content limitations remain covered by the backend regression suites.
