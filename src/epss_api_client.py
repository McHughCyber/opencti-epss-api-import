"""
EPSS API Client for OpenCTI Connector

This module handles communication with the FIRST.org EPSS API and CSV data downloads.
"""

import gzip
import os
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


class EPSSAPIClient:
    """
    Client for interacting with FIRST.org EPSS API and CSV data
    """

    def __init__(self, config, logger):
        """
        Initialize the EPSS API client
        
        Args:
            config: Configuration object
            logger: Logger instance
        """
        self.config = config
        self.logger = logger
        
        # Setup HTTP session with retry strategy
        self.session = self._create_session()
        
        # Cache directory setup
        self.cache_dir = Path(config.epss_cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    def _create_session(self) -> requests.Session:
        """
        Create HTTP session with retry strategy
        
        Returns:
            Configured requests session
        """
        session = requests.Session()
        
        # Retry strategy
        retry_strategy = Retry(
            total=self.config.max_retries,
            backoff_factor=1,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["HEAD", "GET", "OPTIONS"]
        )
        
        adapter = HTTPAdapter(max_retries=retry_strategy)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        
        # Set timeout
        session.timeout = self.config.epss_api_timeout
        
        return session

    def _get_csv_url(self, date: Optional[datetime] = None) -> str:
        """
        Generate CSV URL for specific date
        
        Args:
            date: Date for CSV (defaults to today)
            
        Returns:
            CSV URL string
        """
        if date is None:
            date = datetime.now()
        
        date_str = date.strftime("%Y-%m-%d")
        return self.config.epss_csv_url.format(date=date_str)

    def _get_cache_path(self, date: Optional[datetime] = None) -> Path:
        """
        Get cache file path for specific date
        
        Args:
            date: Date for cache file (defaults to today)
            
        Returns:
            Path to cache file
        """
        if date is None:
            date = datetime.now()
        
        date_str = date.strftime("%Y-%m-%d")
        return self.cache_dir / f"epss_scores-{date_str}.csv.gz"

    def _is_cache_valid(self, cache_path: Path, max_age_hours: int = 24) -> bool:
        """
        Check if cache file is valid and not too old
        
        Args:
            cache_path: Path to cache file
            max_age_hours: Maximum age in hours
            
        Returns:
            True if cache is valid, False otherwise
        """
        if not cache_path.exists():
            return False
        
        # Check file age
        file_age = datetime.now() - datetime.fromtimestamp(cache_path.stat().st_mtime)
        return file_age.total_seconds() < (max_age_hours * 3600)

    def _download_csv(self, url: str, cache_path: Path) -> bool:
        """
        Download CSV file from URL
        
        Args:
            url: URL to download from
            cache_path: Local path to save file
            
        Returns:
            True if download successful, False otherwise
        """
        try:
            self.logger.info(f"Downloading EPSS data from: {url}")
            
            response = self.session.get(url, stream=True)
            response.raise_for_status()
            
            # Download with progress tracking
            total_size = int(response.headers.get('content-length', 0))
            downloaded = 0
            
            with open(cache_path, 'wb') as f:
                for chunk in response.iter_content(chunk_size=8192):
                    if chunk:
                        f.write(chunk)
                        downloaded += len(chunk)
                        
                        if total_size > 0:
                            progress = (downloaded / total_size) * 100
                            if downloaded % (1024 * 1024) == 0:  # Log every MB
                                self.logger.debug(f"Download progress: {progress:.1f}%")
            
            self.logger.info(f"Downloaded EPSS data: {downloaded:,} bytes")
            return True
            
        except requests.exceptions.RequestException as e:
            self.logger.error(f"Failed to download EPSS data: {e}")
            return False
        except Exception as e:
            self.logger.error(f"Unexpected error during download: {e}")
            return False

    def _cleanup_old_cache(self) -> None:
        """
        Clean up old cache files
        """
        try:
            cutoff_date = datetime.now() - timedelta(days=self.config.epss_cache_cleanup_days)
            
            for cache_file in self.cache_dir.glob("epss_scores-*.csv.gz"):
                file_time = datetime.fromtimestamp(cache_file.stat().st_mtime)
                if file_time < cutoff_date:
                    self.logger.debug(f"Removing old cache file: {cache_file.name}")
                    cache_file.unlink()
                    
        except Exception as e:
            self.logger.warning(f"Failed to cleanup old cache files: {e}")

    def get_epss_data(self, date: Optional[datetime] = None, force_download: bool = False) -> Optional[Path]:
        """
        Get EPSS data file (download if needed)
        
        Args:
            date: Date for EPSS data (defaults to today)
            force_download: Force download even if cache exists
            
        Returns:
            Path to EPSS data file or None if failed
        """
        if date is None:
            date = datetime.now()
        
        cache_path = self._get_cache_path(date)
        
        # Check if we can use cached file
        if not force_download and self._is_cache_valid(cache_path):
            self.logger.info(f"Using cached EPSS data: {cache_path.name}")
            return cache_path
        
        # Download new data
        url = self._get_csv_url(date)
        
        if self._download_csv(url, cache_path):
            self.logger.info(f"EPSS data downloaded successfully: {cache_path.name}")
            
            # Cleanup old cache files
            self._cleanup_old_cache()
            
            return cache_path
        else:
            # Try previous day if today's data not available
            if date.date() == datetime.now().date():
                self.logger.warning("Today's EPSS data not available, trying previous day")
                yesterday = date - timedelta(days=1)
                return self.get_epss_data(yesterday, force_download)
            
            return None

    def get_epss_for_cve(self, cve_id: str) -> Optional[Dict[str, float]]:
        """
        Get EPSS data for specific CVE via API
        
        Args:
            cve_id: CVE identifier (e.g., CVE-2024-1234)
            
        Returns:
            Dictionary with epss and percentile scores or None
        """
        try:
            url = f"{self.config.epss_api_url}?cve={cve_id}"
            
            self.logger.debug(f"Fetching EPSS data for {cve_id}")
            response = self.session.get(url)
            response.raise_for_status()
            
            data = response.json()
            
            if 'data' in data and data['data']:
                cve_data = data['data'][0]
                return {
                    'epss': float(cve_data.get('epss', 0.0)),
                    'percentile': float(cve_data.get('percentile', 0.0))
                }
            
            return None
            
        except requests.exceptions.RequestException as e:
            self.logger.error(f"Failed to fetch EPSS data for {cve_id}: {e}")
            return None
        except (KeyError, ValueError, TypeError) as e:
            self.logger.error(f"Invalid EPSS data format for {cve_id}: {e}")
            return None

    def get_epss_batch(self, cve_ids: List[str]) -> Dict[str, Dict[str, float]]:
        """
        Get EPSS data for multiple CVEs via API
        
        Args:
            cve_ids: List of CVE identifiers
            
        Returns:
            Dictionary mapping CVE IDs to EPSS data
        """
        results = {}
        
        # Process in batches to avoid URL length limits
        batch_size = 50
        for i in range(0, len(cve_ids), batch_size):
            batch = cve_ids[i:i + batch_size]
            
            try:
                cve_list = ','.join(batch)
                url = f"{self.config.epss_api_url}?cve={cve_list}"
                
                self.logger.debug(f"Fetching EPSS data for batch of {len(batch)} CVEs")
                response = self.session.get(url)
                response.raise_for_status()
                
                data = response.json()
                
                if 'data' in data:
                    for cve_data in data['data']:
                        cve_id = cve_data.get('cve')
                        if cve_id:
                            results[cve_id] = {
                                'epss': float(cve_data.get('epss', 0.0)),
                                'percentile': float(cve_data.get('percentile', 0.0))
                            }
                
                # Rate limiting - small delay between batches
                time.sleep(0.1)
                
            except requests.exceptions.RequestException as e:
                self.logger.error(f"Failed to fetch EPSS data for batch: {e}")
            except (KeyError, ValueError, TypeError) as e:
                self.logger.error(f"Invalid EPSS data format for batch: {e}")
        
        return results

    def test_connection(self) -> bool:
        """
        Test connection to EPSS API
        
        Returns:
            True if connection successful, False otherwise
        """
        try:
            # Test with a simple API call
            url = f"{self.config.epss_api_url}?limit=1"
            response = self.session.get(url, timeout=10)
            response.raise_for_status()
            
            self.logger.info("EPSS API connection test successful")
            return True
            
        except Exception as e:
            self.logger.error(f"EPSS API connection test failed: {e}")
            return False

