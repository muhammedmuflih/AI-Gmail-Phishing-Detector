# AI Gmail Phishing Detector

A Flask application that demonstrates rule-based email triage with four fictional messages.

## Reviewer demo and data handling

The demo scores sender, domain, and message signals and displays the resulting labels. Muflih contributed application files, dependency updates, and documentation.

```mermaid
flowchart LR
    A[Synthetic messages] --> B[Input and preprocessing]
    B --> C[Rule-based scoring]
    C --> D[Dashboard for human review]
```

Select **Analyze example emails** to classify four built-in fixtures using reserved domains. The demo accepts no mailbox credentials and stores no email content. The current source tree excludes the legacy CSV datasets and application log. Saved training notebook outputs were cleared. Serialized models remain excluded from Vercel, and the demo does not load them. Treat the labels as a review aid.

The training notebooks are retained as a record of the original experiments. Anyone reproducing them must supply synthetic or appropriately licensed data. Older commits may still contain versions of the removed files.

## Run locally

1. Create and activate a Python virtual environment.
2. Install dependencies with `python -m pip install -r requirements.txt`.
3. Run `python app.py` and open `http://localhost:5000`.
4. Select **Analyze example emails** and review the category and risk label for each example.

## Team

- Muflih contributed application development, model integration, dependency updates, and documentation.
- Fasalu Rahman is credited in the project documentation for model development, data processing, feature engineering, and model optimization.
