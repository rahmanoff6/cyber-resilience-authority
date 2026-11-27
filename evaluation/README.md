# Detector evaluation

Cyber Resilience Authority shows TP / FP / FN / TN, accuracy, precision, recall and F1 **only** from
reports produced by this pipeline on labelled data. Until a report exists, every
evaluation panel says **NOT YET MEASURED**. Scan history is never used as ground truth
(it has no labels, and it is biased toward what you chose to scan).

## 1. Prepare a labelled CSV

```csv
input,label
https://paypal.com.secure-login.xyz/webscr,phishing
https://www.wikipedia.org/,benign
```

* `input`: the sample (URL, message text, or for `deepfake` / `ransomware_file` a file path
  relative to the CSV).
* `label`: accepted positive values: `1, malicious, phishing, spam, ransomware, fake,
  synthetic …`; negative: `0, benign, legitimate, ham, safe, real, genuine …`.
  Use `--positive-values` / `--negative-values` when a dataset uses its own convention
  (always read the dataset's documentation for which value means malicious).
* Other column names: `--input-column`, `--label-column`.
* Empty rows, unknown labels and duplicate inputs are skipped and counted in the report.

Optional sidecar `<dataset>.meta.json` (copied into every report):

```json
{
  "name": "PhiUSIIL (sampled 2,000 URLs)",
  "source": "UCI Machine Learning Repository, dataset 967",
  "license": "CC BY 4.0",
  "collected": "2026-11-17",
  "description": "Stratified random sample, seed 7",
  "independent_of_development": true
}
```

Set `independent_of_development` to `true` **only** if no rule, threshold or prompt was
adjusted while looking at this dataset. The UI shows "Measured · not independent" otherwise.

## 2. Run

```bash
python -m backend.evaluation --detector url  --dataset evaluation/datasets/urls.csv  --split test
python -m backend.evaluation --detector text --dataset evaluation/datasets/mails.csv --split test --mode ai
```

* Detectors: `url`, `text`, `ransomware`, `ransomware_file`, `deepfake`.
* `--mode heuristic` (default) evaluates the deterministic engine; `--mode ai` runs the full
  pipeline through Ollama, one sample at a time. If the model is unavailable for any sample
  the run is saved as **invalid**, because the metrics would describe the fallback, not the AI.
* `--split` uses a deterministic hash of each sample (salted, default 30 % test). The
  same file always splits the same way regardless of row order. Tune rules on `--split dev`
  only; report `--split test`.
* Exit code is 2 when the run is invalid.

## 3. Results

* Latest: `evaluation/results/<detector>.<mode>.json` (served read-only by `GET /api/evaluation/`)
* Every run is archived in `evaluation/results/archive/`.

Each report records: dataset file name, SHA-256 and provenance; split parameters; sample
and class counts; confusion matrix; accuracy, precision and recall with Wilson 95 % confidence
intervals; F1, specificity, FPR, FNR and MCC as point estimates; two alternative operating points (risk ≥ medium,
risk ≥ high); coverage (decided / abstained / errors / degraded); up to 25 misclassified
examples; detector thresholds and rule IDs; Python and package versions; git commit; the
exact command line.

## Candidate public datasets (not bundled)

Download them yourself and check each licence and label convention. None of these was
reachable from the build environment, so **no benchmark has been run yet**.

| Detector | Dataset | Notes |
|---|---|---|
| url | PhiUSIIL Phishing URL Dataset (UCI #967, CC BY 4.0) | Legitimate URLs are mostly homepages, which makes negatives easy; report that bias. |
| url | Phishing URLs from PhishTank / OpenPhish + benign from the Tranco list | Build a dated snapshot; sample benign URLs with paths, not just homepages. |
| text | Nazario phishing corpus + Enron / SpamAssassin ham | Spam ≠ phishing: do not use generic spam as positives. |
| ransomware_file | Benign: system binaries you own; malicious: MalwareBazaar samples **inside an isolated VM only** | Never handle live malware on the host running Cyber Resilience Authority. |
| deepfake | FaceForensics++ / Celeb-DF / DFDC (access by request) | Respect each dataset's usage terms; faces are personal data. |
