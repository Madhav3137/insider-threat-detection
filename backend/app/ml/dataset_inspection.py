"""Reusable Dataset Inspection Module for CERT Insider Threat Dataset R4.2.

Inspects all dataset files recursively with memory-efficient streaming,
extracts schemas, row/column counts, missing values, unique users,
date ranges, duplicate checks, and maps each file to its cybersecurity role.
"""

import os
import sys
import json
import csv
import logging
from pathlib import Path
from typing import Dict, Any, List, Optional, Set, Tuple

import pandas as pd
import numpy as np

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("dataset_inspection")


def format_bytes(size: int) -> str:
    """Format bytes into a human-readable string."""
    power = 2**10
    n = float(size)
    labels = ["B", "KB", "MB", "GB", "TB"]
    i = 0
    while n >= power and i < len(labels) - 1:
        n /= power
        i += 1
    return f"{n:.2f} {labels[i]}"


def count_file_lines(file_path: Path) -> int:
    """Fast binary count of newlines in a file."""
    total = 0
    with open(file_path, "rb") as f:
        buf = bytearray(1024 * 1024 * 8)  # 8MB chunk
        while True:
            read_bytes = f.readinto(buf)
            if not read_bytes:
                break
            total += buf[:read_bytes].count(b"\n")
    return total


class DatasetInspector:
    """Comprehensive inspector for CERT Insider Threat Dataset."""

    CATEGORY_MAP = {
        "logon.csv": "logon_activity",
        "file.csv": "file_activity",
        "device.csv": "device_usb_activity",
        "email.csv": "email_activity",
        "http.csv": "http_web_activity",
        "psychometric.csv": "psychometric_profile",
        "insiders.csv": "ground_truth_master",
    }

    def __init__(self, base_dir: Path):
        self.base_dir = Path(base_dir).resolve()
        if not self.base_dir.exists():
            raise FileNotFoundError(f"Base dataset directory does not exist: {self.base_dir}")

    def categorize_file(self, rel_path: str) -> str:
        """Categorizes file based on relative path and file name."""
        name = os.path.basename(rel_path)
        if name in self.CATEGORY_MAP:
            return self.CATEGORY_MAP[name]
        if "LDAP" in rel_path:
            return "ldap_organizational_census"
        if "answers" in rel_path:
            if name.endswith(".txt"):
                return "ground_truth_documentation"
            if name.startswith("r4.2-"):
                return "ground_truth_incident_observables"
            return "ground_truth_reference"
        if name.endswith(".txt"):
            return "documentation"
        return "other_data"

    def inspect_file(self, file_path: Path) -> Dict[str, Any]:
        """Inspects a single file and extracts key metadata and statistics."""
        rel_path = str(file_path.relative_to(self.base_dir))
        category = self.categorize_file(rel_path)
        file_size = file_path.stat().st_size
        logger.info("Inspecting: %s (%s, category: %s)", rel_path, format_bytes(file_size), category)

        # Handle non-CSV text or license files
        if not file_path.name.endswith(".csv"):
            total_lines = count_file_lines(file_path)
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                first_few = [f.readline().strip() for _ in range(3)]
            return {
                "file_path": rel_path,
                "file_name": file_path.name,
                "category": category,
                "size_bytes": file_size,
                "size_formatted": format_bytes(file_size),
                "is_csv": False,
                "number_of_rows": total_lines,
                "number_of_columns": None,
                "column_names": [],
                "data_types": {},
                "sample_records": first_few,
                "missing_values": {},
                "unique_users_count": None,
                "timestamp_range": None,
                "duplicate_records": 0,
            }

        # Handle variable-length incident observables in answers directory
        if category == "ground_truth_incident_observables":
            return self._inspect_variable_csv(file_path, rel_path, category, file_size)

        # Handle standard CSV files (small vs large)
        return self._inspect_standard_csv(file_path, rel_path, category, file_size)

    def _inspect_variable_csv(
        self, file_path: Path, rel_path: str, category: str, file_size: int
    ) -> Dict[str, Any]:
        """Inspects CERT answers/*.csv which have variable-length rows."""
        row_count = 0
        samples = []
        user_ids = set()
        dates = []

        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            reader = csv.reader(f)
            for row in reader:
                if not row:
                    continue
                row_count += 1
                if row_count <= 3:
                    samples.append(row)
                # Row format: [activity_type, id, date, user, pc, ...]
                if len(row) >= 4:
                    dates.append(row[2])
                    user_ids.add(row[3])

        date_range = None
        if dates:
            date_range = {"start": dates[0], "end": dates[-1]}

        return {
            "file_path": rel_path,
            "file_name": file_path.name,
            "category": category,
            "size_bytes": file_size,
            "size_formatted": format_bytes(file_size),
            "is_csv": True,
            "is_variable_length": True,
            "number_of_rows": row_count,
            "number_of_columns": "Variable (chronological multi-telemetry log)",
            "column_names": ["activity_type", "id", "date", "user", "pc", "..."],
            "data_types": {"activity_type": "string", "id": "string", "date": "string", "user": "string"},
            "sample_records": samples,
            "missing_values": {},
            "unique_users_count": len(user_ids),
            "unique_users_sample": list(user_ids)[:5],
            "timestamp_range": date_range,
            "duplicate_records": 0,
        }

    def _inspect_standard_csv(
        self, file_path: Path, rel_path: str, category: str, file_size: int
    ) -> Dict[str, Any]:
        """Inspects standard CSV with either full in-memory or streaming mode."""
        # Read header and sample rows
        sample_df = pd.read_csv(file_path, nrows=5)
        columns = list(sample_df.columns)
        dtypes = {col: str(dtype) for col, dtype in sample_df.dtypes.items()}
        sample_records = sample_df.head(3).to_dict(orient="records")

        # Fast line count for total rows
        total_lines = count_file_lines(file_path)
        number_of_rows = max(0, total_lines - 1)

        # Detect user and timestamp columns
        user_col = next((col for col in columns if col.lower() in ("user", "user_id")), None)
        date_col = next((col for col in columns if col.lower() in ("date", "timestamp", "start")), None)

        missing_values: Dict[str, Any] = {}
        unique_users_count: Optional[int] = None
        unique_users_sample: List[str] = []
        timestamp_range: Optional[Dict[str, str]] = None
        duplicate_records = 0

        # Optimization: for files < 150 MB (device.csv, file.csv, logon.csv, LDAP, psychometric, insiders)
        if file_size < 150 * 1024 * 1024:
            df = pd.read_csv(file_path)
            number_of_rows = len(df)
            null_counts = df.isna().sum()
            missing_values = {
                col: {"count": int(null_counts[col]), "pct": round(float(null_counts[col] / len(df) * 100), 2)}
                for col in columns
            }
            duplicate_records = int(df.duplicated().sum())

            if user_col and user_col in df.columns:
                unique_users = df[user_col].dropna().unique()
                unique_users_count = len(unique_users)
                unique_users_sample = [str(u) for u in unique_users[:5]]

            if date_col and date_col in df.columns and len(df) > 0:
                valid_dates = df[date_col].dropna()
                if len(valid_dates) > 0:
                    timestamp_range = {
                        "start": str(valid_dates.iloc[0]),
                        "end": str(valid_dates.iloc[-1]),
                    }

        else:
            # Large files (email.csv ~1.36GB, http.csv ~14.5GB): chunked streaming
            logger.info("Streaming large file %s with chunksize=1,000,000...", rel_path)
            null_accum: Dict[str, int] = {col: 0 for col in columns}
            user_set: Set[str] = set()
            first_date: Optional[str] = None
            last_date: Optional[str] = None
            seen_ids: Set[int] = set()
            duplicate_ids = 0

            # Only read needed columns for streaming to minimize RAM & CPU
            use_cols = [c for c in [user_col, date_col, "id"] if c in columns]
            
            # If no key columns, use all columns
            cols_to_stream = use_cols if use_cols else columns

            for chunk in pd.read_csv(file_path, usecols=cols_to_stream, chunksize=1_000_000):
                for c in cols_to_stream:
                    null_accum[c] += int(chunk[c].isna().sum())

                if user_col and user_col in chunk.columns:
                    user_set.update(chunk[user_col].dropna().unique())

                if date_col and date_col in chunk.columns:
                    non_null_dates = chunk[date_col].dropna()
                    if not non_null_dates.empty:
                        if first_date is None:
                            first_date = str(non_null_dates.iloc[0])
                        last_date = str(non_null_dates.iloc[-1])

                if "id" in chunk.columns:
                    for item_id in chunk["id"]:
                        h = hash(item_id)
                        if h in seen_ids:
                            duplicate_ids += 1
                        else:
                            seen_ids.add(h)

            missing_values = {
                col: {
                    "count": null_accum.get(col, 0),
                    "pct": round(float(null_accum.get(col, 0) / max(1, number_of_rows) * 100), 2),
                }
                for col in columns
            }
            if user_col:
                unique_users_count = len(user_set)
                unique_users_sample = list(user_set)[:5]

            if first_date and last_date:
                timestamp_range = {"start": first_date, "end": last_date}

            duplicate_records = duplicate_ids

        return {
            "file_path": rel_path,
            "file_name": file_path.name,
            "category": category,
            "size_bytes": file_size,
            "size_formatted": format_bytes(file_size),
            "is_csv": True,
            "is_variable_length": False,
            "number_of_rows": number_of_rows,
            "number_of_columns": len(columns),
            "column_names": columns,
            "data_types": dtypes,
            "sample_records": sample_records,
            "missing_values": missing_values,
            "unique_users_count": unique_users_count,
            "unique_users_sample": unique_users_sample,
            "timestamp_range": timestamp_range,
            "duplicate_records": duplicate_records,
        }

    def inspect_all(self, output_json: Optional[Path] = None) -> Dict[str, Any]:
        """Recursively finds and inspects all data files in the base directory."""
        all_files = sorted(list(self.base_dir.rglob("*")))
        data_files = [
            f for f in all_files
            if f.is_file() and not f.name.startswith(".") and not f.name.endswith(".DS_Store")
        ]

        logger.info("Found %d total data files in %s", len(data_files), self.base_dir)

        inspected_results: List[Dict[str, Any]] = []
        category_summary: Dict[str, int] = {}
        total_size_bytes = 0
        total_rows = 0

        for f in data_files:
            res = self.inspect_file(f)
            inspected_results.append(res)
            cat = res["category"]
            category_summary[cat] = category_summary.get(cat, 0) + 1
            total_size_bytes += res["size_bytes"]
            if res.get("number_of_rows"):
                total_rows += res["number_of_rows"]

        report = {
            "dataset_name": "CERT Insider Threat Dataset Release 4.2",
            "inspection_root": str(self.base_dir),
            "total_files": len(inspected_results),
            "total_size_bytes": total_size_bytes,
            "total_size_formatted": format_bytes(total_size_bytes),
            "total_rows_approx": total_rows,
            "categories": category_summary,
            "files": inspected_results,
        }

        if output_json:
            output_path = Path(output_json).resolve()
            output_path.parent.mkdir(parents=True, exist_ok=True)
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2)
            logger.info("Saved inspection report to %s", output_path)

        return report


def main():
    import argparse

    parser = argparse.ArgumentParser(description="CERT Insider Threat Dataset Inspector")
    parser.add_argument(
        "--dataset-dir",
        type=str,
        default="datasets/cert-r4.2",
        help="Path to CERT dataset directory",
    )
    parser.add_argument(
        "--output",
        type=str,
        default="reports/dataset_inspection.json",
        help="Path to output JSON inspection report",
    )

    args = parser.parse_args()
    inspector = DatasetInspector(Path(args.dataset_dir))
    report = inspector.inspect_all(output_json=Path(args.output))
    print(f"\nInspection complete! Processed {report['total_files']} files ({report['total_size_formatted']}).")
    print(f"Report written to: {args.output}")


if __name__ == "__main__":
    main()
