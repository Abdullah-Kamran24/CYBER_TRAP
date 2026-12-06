
import json
from pathlib import Path

import pandas as pd
import sklearn
import joblib

from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import make_pipeline
from sklearn.metrics import classification_report, confusion_matrix


ROOT = Path(__file__).resolve().parent

FEATURES = [
    'total_events',
    'failed_logins',
    'successful_logins',
    'unique_usernames',
    'command_count',
    'unique_commands',
    'duration_seconds',
    'stage_count',
    'average_command_interval'
]

MODEL_VERSION = 'synthetic_v1'
DATA_ORIGIN = 'synthetic'


def main():

    # =====================================
    # 1. Dataset and model directories
    # =====================================

    data = ROOT / 'training_data'
    saved = ROOT / 'saved_model'

    saved.mkdir(parents=True, exist_ok=True)

    # =====================================
    # 2. Dataset paths
    # =====================================

    train_path = data / 'train.csv'
    test_path = data / 'test.csv'

    if not train_path.exists():
        raise FileNotFoundError(
            f"Training dataset not found: {train_path}"
        )

    if not test_path.exists():
        raise FileNotFoundError(
            f"Testing dataset not found: {test_path}"
        )

    # =====================================
    # 3. Load datasets
    # =====================================

    train = pd.read_csv(train_path)
    test = pd.read_csv(test_path)

    print("[OK] Training and testing datasets loaded.")

    # =====================================
    # 4. Validate required columns
    # =====================================

    required_columns = FEATURES + ['label']

    for column in required_columns:

        if column not in train.columns:
            raise ValueError(
                f"Missing training column: {column}"
            )

        if column not in test.columns:
            raise ValueError(
                f"Missing testing column: {column}"
            )

    # =====================================
    # 5. Validate labels
    # =====================================

    if not train['label'].isin([0, 1]).all():
        raise ValueError(
            "Training labels must contain only 0 and 1."
        )

    if not test['label'].isin([0, 1]).all():
        raise ValueError(
            "Testing labels must contain only 0 and 1."
        )

    if train.empty or test.empty:
        raise ValueError("Training or testing dataset is empty.")

    # =====================================
    # 6. Keep only normal training sessions
    # =====================================

    train = train[train['label'] == 0].copy()

    if train.empty:
        raise ValueError(
            "No normal sessions (label 0) found in training data."
        )

    print("[OK] Normal training sessions selected.")

    # =====================================
    # 7. Convert features to numeric values
    # =====================================

    for column in FEATURES:

        train[column] = pd.to_numeric(
            train[column],
            errors='coerce'
        )

        test[column] = pd.to_numeric(
            test[column],
            errors='coerce'
        )

        if train[column].isna().all():
            raise ValueError(
                f"No valid training values in feature: {column}"
            )

        if test[column].isna().all():
            raise ValueError(
                f"No valid testing values in feature: {column}"
            )

    # =====================================
    # 8. Prepare training and testing data
    # =====================================

    X_train = train[FEATURES]
    X_test = test[FEATURES]

    y_test = test['label'].astype(int)

    # =====================================
    # 9. Create Isolation Forest pipeline
    # =====================================

    model = make_pipeline(

        SimpleImputer(
            strategy='median',
            add_indicator=True
        ),

        IsolationForest(
            n_estimators=150,
            contamination=0.05,
            random_state=42,
            n_jobs=2
        )
    )

    # =====================================
    # 10. Train model
    # =====================================

    model.fit(X_train)

    print("[OK] Isolation Forest training completed.")

    # =====================================
    # 11. Predict anomalies
    # =====================================

    predictions = model.predict(X_test)

    # -1 = Anomaly
    #  1 = Normal

    pred = (predictions == -1).astype(int)

    # =====================================
    # 12. Evaluate model
    # =====================================

    report = {

        'origin': DATA_ORIGIN,

        'disclaimer': (
            'Trained and evaluated on SYNTHETIC sessions. These metrics describe '
            'the model on that synthetic dataset only and are not a measure of '
            'real-world detection accuracy.'
        ),

        'training_rows': len(train),

        'test_rows': len(test),

        'normal_training_rows': len(train),

        'test_normal_rows': int((y_test == 0).sum()),

        'test_anomaly_rows': int((y_test == 1).sum()),

        'model_version': MODEL_VERSION,

        'sklearn_version': sklearn.__version__,

        'confusion_matrix': confusion_matrix(
            y_test,
            pred,
            labels=[0, 1]
        ).tolist(),

        'metrics': classification_report(
            y_test,
            pred,
            labels=[0, 1],
            output_dict=True,
            zero_division=0
        )
    }

    # =====================================
    # 13. Save trained model
    # =====================================

    model_bundle = {

        'model': model,

        'features': FEATURES,

        'version': MODEL_VERSION,

        'origin': DATA_ORIGIN,

        'sklearn_version': sklearn.__version__
    }

    model_path = saved / 'isolation_forest.joblib'

    joblib.dump(model_bundle, model_path)

    # =====================================
    # 14. Save evaluation report
    # =====================================

    evaluation_path = saved / 'evaluation.json'

    evaluation_path.write_text(
        json.dumps(report, indent=2)
    )

    # =====================================
    # 15. Display results
    # =====================================

    print("\n========== TRAINING COMPLETED ==========")

    print("Training records:", len(train))
    print("Testing records:", len(test))
    print("Model version:", MODEL_VERSION)
    print("Dataset origin:", DATA_ORIGIN)

    print("\n========== EVALUATION RESULTS ==========")

    print(json.dumps(report, indent=2))

    print("\nModel saved at:")
    print(model_path)

    print("\nEvaluation saved at:")
    print(evaluation_path)


if __name__ == '__main__':
    main()

