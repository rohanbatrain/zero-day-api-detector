"""Zero-Day API Anomaly Detection System — core package.

Phase 1 (offline ML core):
    parser                  -> HTTP request parsing
    pii                     -> PII stripping / sanitization
    feature_engineering     -> structural + protocol + behavioural features
    dataset_generator       -> synthetic normal/anomalous traffic
    train                   -> Isolation Forest training
    predict                 -> scoring / inference
    evaluation              -> metrics, plots, reports
"""

__version__ = "1.0.0"
