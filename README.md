# AI Gmail Phishing Detector

A Flask and scikit-learn application for triaging potentially suspicious email in a web dashboard.

## Reviewer demo and data handling

This Flask project uses scikit-learn and rule-based signals to classify messages and surface potentially suspicious items for review. Muflih contributed application files, dependency updates, and documentation.

```mermaid
flowchart LR
    A[Synthetic messages] --> B[Input and preprocessing]
    B --> C[Model and rule-based scoring]
    C --> D[Dashboard for human review]
```

Use the existing local setup with synthetic email examples and review the expected labels in the dashboard. Avoid connecting a real inbox for documentation or screenshots. Current sample files include email-like addresses and URLs. Review datasets, logs, model provenance, and repository history before redistributing samples or promoting the repository. The workflow is presented as a review aid. No production effectiveness or measured accuracy is asserted here.

## Run locally

1. Create and activate a Python virtual environment.
2. Install dependencies with `python -m pip install -r requirements.txt`.
3. Run `python app.py` and open `http://localhost:5000`.
4. For demos, use synthetic email examples in a local environment. Record the dataset and evaluation method before reporting any model performance.

## Team

- Muflih contributed application development, model integration, dependency updates, and documentation.
- Fasalu Rahman is credited in the project documentation for model development, data processing, feature engineering, and model optimization.
