"""Feature Engineering Pipeline for CERT Insider Threat Detection.

Streams raw multi-gigabyte event streams (logon, device, file, email, http)
and computes high-signal daily behavioral feature vectors per user without
loading unnecessary raw text or entire files into memory.
"""

import os
import sys
import time
import logging
from pathlib import Path
from typing import Dict, Any, List, Optional, Set, Tuple
from collections import defaultdict

import pandas as pd
import numpy as np

# Ensure app imports work
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from app.ml.preprocessing import (
    normalize_user_id,
    extract_date_and_time_parts,
    check_external_recipients,
    extract_domain,
    extract_file_extension,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("feature_engineering")


# Known high-signal domain sets derived from CERT threat taxonomy
JOB_SEARCH_DOMAINS = {
    "monster.com",
    "indeed.com",
    "careerbuilder.com",
    "simplyhired.com",
    "linkedin.com",
    "jobhuntersbible.com",
    "job-hunt.org",
    "craigslist.org",
    "dice.com",
    "jobing.com",
}

CLOUD_STORAGE_DOMAINS = {
    "wikileaks.org",
    "dropbox.com",
    "drive.google.com",
}


class CERTFeatureExtractor:
    """Builds user-day behavioral feature matrices from raw CERT r4.2 telemetry."""

    def __init__(self, raw_data_dir: Path):
        self.raw_data_dir = Path(raw_data_dir).resolve()
        if not self.raw_data_dir.exists():
            raise FileNotFoundError(f"Raw dataset directory not found: {self.raw_data_dir}")

    def process_logon(self) -> pd.DataFrame:
        """Extracts authentication and logon behavioral features."""
        file_path = self.raw_data_dir / "logon.csv"
        logger.info("Processing logon events from %s...", file_path.name)
        t0 = time.time()

        df = pd.read_csv(file_path, usecols=["date", "user", "pc", "activity"])
        norm_date, hour, is_weekend = extract_date_and_time_parts(df["date"])
        df["date"] = norm_date
        df["user_id"] = normalize_user_id(df["user"])

        # Flag activities
        is_logon = (df["activity"] == "Logon").astype(int)
        df["is_logon"] = is_logon
        df["is_after_hours_logon"] = (is_logon & ((hour < 8) | (hour >= 18))).astype(int)
        df["is_weekend_logon"] = (is_logon & is_weekend).astype(int)

        # Computer tracking for logons only
        df["login_pc"] = df["pc"].where(df["is_logon"] == 1, np.nan)

        agg = df.groupby(["user_id", "date"]).agg(
            login_count=("is_logon", "sum"),
            unique_login_computers=("login_pc", lambda s: s.dropna().nunique()),
            after_hours_login_count=("is_after_hours_logon", "sum"),
            weekend_login_count=("is_weekend_logon", "sum"),
        ).reset_index()

        logger.info(
            "Completed logon processing in %.2fs. Generated %d user-day rows.",
            time.time() - t0,
            len(agg),
        )
        return agg

    def process_device(self) -> pd.DataFrame:
        """Extracts USB and removable drive activity features."""
        file_path = self.raw_data_dir / "device.csv"
        logger.info("Processing device events from %s...", file_path.name)
        t0 = time.time()

        df = pd.read_csv(file_path, usecols=["date", "user", "pc", "activity"])
        norm_date, _, _ = extract_date_and_time_parts(df["date"])
        df["date"] = norm_date
        df["user_id"] = normalize_user_id(df["user"])

        df["is_connect"] = (df["activity"] == "Connect").astype(int)
        df["is_disconnect"] = (df["activity"] == "Disconnect").astype(int)

        agg = df.groupby(["user_id", "date"]).agg(
            usb_connect_count=("is_connect", "sum"),
            usb_disconnect_count=("is_disconnect", "sum"),
            unique_devices=("pc", "nunique"),
        ).reset_index()

        logger.info(
            "Completed device processing in %.2fs. Generated %d user-day rows.",
            time.time() - t0,
            len(agg),
        )
        return agg

    def process_file(self) -> pd.DataFrame:
        """Extracts removable media file copy features."""
        file_path = self.raw_data_dir / "file.csv"
        logger.info("Processing file copy events from %s (ignoring raw content)...", file_path.name)
        t0 = time.time()

        # Omit 'content' column to save massive memory
        df = pd.read_csv(file_path, usecols=["date", "user", "pc", "filename"])
        norm_date, _, _ = extract_date_and_time_parts(df["date"])
        df["date"] = norm_date
        df["user_id"] = normalize_user_id(df["user"])
        df["file_ext"] = extract_file_extension(df["filename"])

        agg = df.groupby(["user_id", "date"]).agg(
            files_copied=("filename", "count"),
            unique_files=("filename", "nunique"),
            unique_file_types=("file_ext", "nunique"),
        ).reset_index()

        logger.info(
            "Completed file processing in %.2fs. Generated %d user-day rows.",
            time.time() - t0,
            len(agg),
        )
        return agg

    def process_email(self) -> pd.DataFrame:
        """Extracts email communications and external recipient features."""
        file_path = self.raw_data_dir / "email.csv"
        logger.info("Processing email communications from %s...", file_path.name)
        t0 = time.time()

        cols = ["date", "user", "to", "cc", "bcc", "size", "attachments"]
        df = pd.read_csv(file_path, usecols=cols)
        norm_date, hour, _ = extract_date_and_time_parts(df["date"])
        df["date"] = norm_date
        df["user_id"] = normalize_user_id(df["user"])

        df["is_external"] = check_external_recipients(df["to"], df["cc"], df["bcc"])
        df["has_attachment"] = (df["attachments"] > 0).astype(int)
        df["is_after_hours"] = ((hour < 8) | (hour >= 18)).astype(int)
        df["is_large_email"] = ((df["size"] > 50000) & (df["attachments"] > 0)).astype(int)

        agg = df.groupby(["user_id", "date"]).agg(
            emails_sent=("user_id", "count"),
            external_email_count=("is_external", "sum"),
            total_attachment_count=("attachments", "sum"),
            emails_with_attachments=("has_attachment", "sum"),
            after_hours_email_count=("is_after_hours", "sum"),
            large_email_count=("is_large_email", "sum"),
        ).reset_index()

        logger.info(
            "Completed email processing in %.2fs. Generated %d user-day rows.",
            time.time() - t0,
            len(agg),
        )
        return agg

    def process_http(self, chunksize: int = 1_500_000) -> pd.DataFrame:
        """Streams and extracts HTTP web browsing metrics in memory-safe chunks."""
        file_path = self.raw_data_dir / "http.csv"
        logger.info(
            "Streaming 28M+ HTTP events from %s (chunksize=%d, ignoring raw content)...",
            file_path.name,
            chunksize,
        )
        t0 = time.time()

        # Cumulative dictionaries for user-date aggregates
        counts_dict: Dict[Tuple[str, str], List[int]] = defaultdict(lambda: [0, 0, 0, 0])
        domains_dict: Dict[Tuple[str, str], Set[str]] = defaultdict(set)

        chunk_idx = 0
        total_rows_scanned = 0

        # Stream without loading the 13GB 'content' column
        for chunk in pd.read_csv(file_path, usecols=["date", "user", "url"], chunksize=chunksize):
            chunk_idx += 1
            total_rows_scanned += len(chunk)

            norm_date, hour, _ = extract_date_and_time_parts(chunk["date"])
            user_id = normalize_user_id(chunk["user"])
            domain = extract_domain(chunk["url"])

            is_job = domain.isin(JOB_SEARCH_DOMAINS).astype(int)
            is_cloud = domain.isin(CLOUD_STORAGE_DOMAINS).astype(int)
            is_after_hours = ((hour < 8) | (hour >= 18)).astype(int)

            chunk["u_id"] = user_id
            chunk["dt"] = norm_date
            chunk["dom"] = domain
            chunk["job"] = is_job
            chunk["cld"] = is_cloud
            chunk["ah"] = is_after_hours

            # Aggregate chunk numerically
            chunk_agg = chunk.groupby(["u_id", "dt"]).agg(
                web_count=("url", "count"),
                job_count=("job", "sum"),
                cloud_count=("cld", "sum"),
                ah_count=("ah", "sum"),
            )

            for (u, d), row in chunk_agg.iterrows():
                counts = counts_dict[(u, d)]
                counts[0] += row["web_count"]
                counts[1] += row["job_count"]
                counts[2] += row["cloud_count"]
                counts[3] += row["ah_count"]

            # Domain set tracking
            domain_groups = chunk.groupby(["u_id", "dt"])["dom"].unique()
            for (u, d), doms in domain_groups.items():
                domains_dict[(u, d)].update(doms)

            if chunk_idx % 5 == 0 or total_rows_scanned >= 28_000_000:
                logger.info(
                    "HTTP streaming progress: %d rows scanned in %.2fs...",
                    total_rows_scanned,
                    time.time() - t0,
                )

        # Assemble final HTTP DataFrame
        logger.info("Assembling aggregated HTTP user-day table...")
        rows = []
        for (u, d), counts in counts_dict.items():
            rows.append({
                "user_id": u,
                "date": d,
                "web_request_count": counts[0],
                "job_search_visits": counts[1],
                "cloud_storage_visits": counts[2],
                "after_hours_web_count": counts[3],
                "unique_domains": len(domains_dict[(u, d)]),
            })

        http_df = pd.DataFrame(rows)
        logger.info(
            "Completed HTTP streaming in %.2fs. Generated %d user-day rows.",
            time.time() - t0,
            len(http_df),
        )
        return http_df

    def build_user_day_matrix(self, output_csv: Path) -> pd.DataFrame:
        """Executes full extraction pipeline and writes validated user_day_features.csv."""
        logger.info("==================================================")
        logger.info("STARTING CERT R4.2 FEATURE ENGINEERING PIPELINE")
        logger.info("==================================================")
        total_start = time.time()

        # Step 1-5: Process each stream
        df_logon = self.process_logon()
        df_device = self.process_device()
        df_file = self.process_file()
        df_email = self.process_email()
        df_http = self.process_http()

        # Step 6: Multi-way Outer Merge
        logger.info("Performing outer merge on user_id and date...")
        merged = df_logon.merge(df_device, on=["user_id", "date"], how="outer")
        merged = merged.merge(df_file, on=["user_id", "date"], how="outer")
        merged = merged.merge(df_email, on=["user_id", "date"], how="outer")
        merged = merged.merge(df_http, on=["user_id", "date"], how="outer")

        # Step 7: Handle missing values & calculate composite indicators
        logger.info("Filling missing activity values with 0 and calculating composite features...")
        feature_cols = [
            c for c in merged.columns if c not in ("user_id", "date")
        ]
        merged[feature_cols] = merged[feature_cols].fillna(0).astype(np.int64)

        # Total events composite metric
        merged["total_events"] = (
            merged["login_count"] +
            merged["usb_connect_count"] +
            merged["usb_disconnect_count"] +
            merged["files_copied"] +
            merged["emails_sent"] +
            merged["web_request_count"]
        ).astype(np.int64)

        # Standard column ordering
        ordered_cols = [
            "user_id",
            "date",
            # Authentication
            "login_count",
            "unique_login_computers",
            "after_hours_login_count",
            "weekend_login_count",
            # Device
            "usb_connect_count",
            "usb_disconnect_count",
            "unique_devices",
            # File
            "files_copied",
            "unique_files",
            "unique_file_types",
            # Email
            "emails_sent",
            "external_email_count",
            "total_attachment_count",
            "emails_with_attachments",
            "after_hours_email_count",
            "large_email_count",
            # HTTP
            "web_request_count",
            "unique_domains",
            "job_search_visits",
            "cloud_storage_visits",
            "after_hours_web_count",
            # Composite
            "total_events",
        ]
        
        merged = merged[ordered_cols].sort_values(by=["date", "user_id"]).reset_index(drop=True)

        # Step 8: Persistence
        output_path = Path(output_csv).resolve()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        logger.info("Writing user-day matrix to %s...", output_path)
        merged.to_csv(output_path, index=False)

        total_elapsed = time.time() - total_start
        file_size_mb = output_path.stat().st_size / (1024 * 1024)
        logger.info("Pipeline finished in %.2fs! Output size: %.2f MB", total_elapsed, file_size_mb)
        return merged


def main():
    import argparse

    parser = argparse.ArgumentParser(description="CERT Insider Threat Feature Engineering")
    parser.add_argument(
        "--raw-dir",
        type=str,
        default="datasets/cert-r4.2/r4.2",
        help="Path to raw CERT r4.2 telemetry directory",
    )
    parser.add_argument(
        "--output",
        type=str,
        default="datasets/processed/user_day_features.csv",
        help="Path to output processed CSV matrix",
    )

    args = parser.parse_args()
    extractor = CERTFeatureExtractor(Path(args.raw_dir))
    df = extractor.build_user_day_matrix(Path(args.output))
    print(f"\nSuccessfully generated {len(df):,} user-day feature records.")
    print(f"Output saved to: {args.output}")


if __name__ == "__main__":
    main()
