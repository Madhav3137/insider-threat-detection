"""Data Preprocessing & Normalization Utilities for CERT Insider Threat Telemetry.

Provides memory-efficient parsers for dates, user IDs, domains, emails,
and file extensions across raw CERT r4.2 streams.
"""

import re
from typing import Optional, List, Tuple, Any
from urllib.parse import urlparse
import pandas as pd
import numpy as np


def normalize_user_id(user_series: pd.Series) -> pd.Series:
    """Normalizes user identifiers (e.g. trims whitespace, standardizes to uppercase)."""
    return user_series.astype(str).str.strip().str.upper()


def extract_date_and_time_parts(date_series: pd.Series) -> Tuple[pd.Series, pd.Series, pd.Series]:
    """Extracts normalized date (YYYY-MM-DD), hour (0-23), and weekend flag (0/1).
    
    Optimized for zero-padded 'MM/DD/YYYY HH:MM:SS' strings in CERT r4.2.
    """
    s = date_series.astype(str).str
    # Extract components: MM/DD/YYYY HH:MM:SS
    month = s[0:2]
    day = s[3:5]
    year = s[6:10]
    hour = s[11:13].astype(int)
    
    # Normalized YYYY-MM-DD
    norm_date = year + "-" + month + "-" + day
    
    # Fast vectorized weekday calculation using pandas datetime conversion on unique dates
    unique_dates = pd.Series(norm_date.unique())
    weekday_map = pd.to_datetime(unique_dates).dt.day_of_week
    is_weekend_map = dict(zip(unique_dates, (weekday_map >= 5).astype(int)))
    is_weekend = norm_date.map(is_weekend_map).fillna(0).astype(int)
    
    return norm_date, hour, is_weekend


def is_external_email(val: Any) -> bool:
    """Returns True if any recipient in a semicolon-separated email list is non-@dtaa.com.
    
    Safely handles NaN, None, and empty strings without dropping records.
    """
    if not isinstance(val, str) or not val:
        return False
    # Split semicolon-delimited recipient list
    for addr in val.split(";"):
        addr = addr.strip()
        if addr and not addr.lower().endswith("@dtaa.com"):
            return True
    return False


def check_external_recipients(to_series: pd.Series, cc_series: pd.Series, bcc_series: pd.Series) -> pd.Series:
    """Vectorized evaluation of external recipients across to, cc, and bcc fields.
    
    Missing values in cc or bcc are treated as empty recipient lists.
    """
    has_ext_to = to_series.apply(is_external_email)
    has_ext_cc = cc_series.apply(is_external_email)
    has_ext_bcc = bcc_series.apply(is_external_email)
    return (has_ext_to | has_ext_cc | has_ext_bcc).astype(int)


def extract_domain(url_series: pd.Series) -> pd.Series:
    """Extracts web domain from URL string using fast string slicing."""
    # Standard format: http://domain.com/path...
    # Splitting by '/' and taking index 2 extracts the netloc
    return url_series.astype(str).str.split("/").str[2].fillna("unknown").str.lower()


def extract_file_extension(filename_series: pd.Series) -> pd.Series:
    """Extracts sanitized file extension from a filename."""
    ext = filename_series.astype(str).str.split(".").str[-1].str.lower()
    # If no dot was present, default to 'unknown'
    return ext.where(filename_series.astype(str).str.contains(r"\."), "none")
