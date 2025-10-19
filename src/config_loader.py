import os
from pathlib import Path
from datetime import datetime, timedelta

import yaml
from pycti import get_config_variable


class ConfigConnector:
    def __init__(self):
        """
        Initialize the EPSS API connector with necessary configurations
        """
        # Load configuration file
        self.load = self._load_config()
        self._initialize_configurations()

    @staticmethod
    def _load_config() -> dict:
        """
        Load the configuration from the YAML file
        :return: Configuration dictionary
        """
        config_file_path = Path(__file__).parents[1].joinpath("config.yml")
        config = (
            yaml.load(open(config_file_path), Loader=yaml.FullLoader)
            if os.path.isfile(config_file_path)
            else {}
        )
        return config

    def _initialize_configurations(self) -> None:
        """
        Connector configuration variables
        :return: None
        """
        # OpenCTI configurations
        self.duration_period = get_config_variable(
            "CONNECTOR_DURATION_PERIOD",
            ["connector", "duration_period"],
            self.load,
            default="PT24H"  # Default 24 hours
        )

        # EPSS connector specific configurations
        self.epss_update_interval = get_config_variable(
            "EPSS_UPDATE_INTERVAL",
            ["epss_connector", "epss_update_interval"],
            self.load,
            default="PT24H"
        )

        self.epss_batch_size = get_config_variable(
            "EPSS_BATCH_SIZE",
            ["epss_connector", "epss_batch_size"],
            self.load,
            default=100
        )

        self.epss_api_timeout = get_config_variable(
            "EPSS_API_TIMEOUT",
            ["epss_connector", "epss_api_timeout"],
            self.load,
            default=60
        )

        self.epss_cache_dir = get_config_variable(
            "EPSS_CACHE_DIR",
            ["epss_connector", "epss_cache_dir"],
            self.load,
            default="/tmp/epss-cache"
        )

        self.epss_cache_cleanup_days = get_config_variable(
            "EPSS_CACHE_CLEANUP_DAYS",
            ["epss_connector", "epss_cache_cleanup_days"],
            self.load,
            default=7
        )

        self.epss_csv_url = get_config_variable(
            "EPSS_CSV_URL",
            ["epss_connector", "epss_csv_url"],
            self.load,
            default="https://epss.empiricalsecurity.com/epss_scores-{date}.csv.gz"
        )

        self.epss_api_url = get_config_variable(
            "EPSS_API_URL",
            ["epss_connector", "epss_api_url"],
            self.load,
            default="https://api.first.org/data/v1/epss"
        )

        # TLP marking
        self.tlp_level = get_config_variable(
            "MARKING_TLP",
            ["epss_connector", "marking_tlp"],
            self.load,
            default="clear"
        )

        # HTTP configurations
        self.http_timeout_seconds = get_config_variable(
            "HTTP_TIMEOUT_SECONDS",
            ["epss_connector", "http_timeout_seconds"],
            self.load,
            default=60
        )

        self.max_retries = get_config_variable(
            "MAX_RETRIES",
            ["epss_connector", "max_retries"],
            self.load,
            default=3
        )

        self.retry_delay_seconds = get_config_variable(
            "RETRY_DELAY_SECONDS",
            ["epss_connector", "retry_delay_seconds"],
            self.load,
            default=30
        )

        # ETag caching
        self.http_etag_cache = get_config_variable(
            "HTTP_ETAG_CACHE",
            ["epss_connector", "http_etag_cache"],
            self.load,
            default=True
        )

        # Confidence level
        self.confidence_level = get_config_variable(
            "CONNECTOR_CONFIDENCE_LEVEL",
            ["epss_connector", "confidence_level"],
            self.load,
            default=70
        )

        # Performance configurations
        self.enable_memory_cleanup = get_config_variable(
            "ENABLE_MEMORY_CLEANUP",
            ["epss_connector", "enable_memory_cleanup"],
            self.load,
            default=True
        )

        # Import Mode Configuration
        self.epss_import_mode = get_config_variable(
            "EPSS_IMPORT_MODE",
            ["epss_connector", "epss_import_mode"],
            self.load,
            default="update-only"
        )
        
        self.epss_create_vulnerabilities = get_config_variable(
            "EPSS_CREATE_VULNERABILITIES",
            ["epss_connector", "epss_create_vulnerabilities"],
            self.load,
            default=False
        )
        
        self.epss_cve_filter_min_score = get_config_variable(
            "EPSS_CVE_FILTER_MIN_SCORE",
            ["epss_connector", "epss_cve_filter_min_score"],
            self.load,
            default=0.0
        )
        
        self.epss_cve_filter_min_percentile = get_config_variable(
            "EPSS_CVE_FILTER_MIN_PERCENTILE",
            ["epss_connector", "epss_cve_filter_min_percentile"],
            self.load,
            default=0.0
        )
        
        self.epss_create_batch_size = get_config_variable(
            "EPSS_CREATE_BATCH_SIZE",
            ["epss_connector", "epss_create_batch_size"],
            self.load,
            default=50
        )

        # Enhanced Features Configuration
        self.epss_enable_priority_updates = get_config_variable(
            "EPSS_ENABLE_PRIORITY_UPDATES",
            ["epss_connector", "epss_enable_priority_updates"],
            self.load,
            default=True
        )

        self.epss_min_cvss_score_for_priority = get_config_variable(
            "EPSS_MIN_CVSS_SCORE_FOR_PRIORITY",
            ["epss_connector", "epss_min_cvss_score_for_priority"],
            self.load,
            default=4.0
        )

        self.epss_enable_incremental_updates = get_config_variable(
            "EPSS_ENABLE_INCREMENTAL_UPDATES",
            ["epss_connector", "epss_enable_incremental_updates"],
            self.load,
            default=False
        )

        self.epss_enable_performance_monitoring = get_config_variable(
            "EPSS_ENABLE_PERFORMANCE_MONITORING",
            ["epss_connector", "epss_enable_performance_monitoring"],
            self.load,
            default=True
        )

        self.epss_enable_data_validation = get_config_variable(
            "EPSS_ENABLE_DATA_VALIDATION",
            ["epss_connector", "epss_enable_data_validation"],
            self.load,
            default=True
        )

        self.epss_use_optimized_queries = get_config_variable(
            "EPSS_USE_OPTIMIZED_QUERIES",
            ["epss_connector", "epss_use_optimized_queries"],
            self.load,
            default=True
        )

        self.epss_query_batch_size = get_config_variable(
            "EPSS_QUERY_BATCH_SIZE",
            ["epss_connector", "epss_query_batch_size"],
            self.load,
            default=1000
        )

        self.epss_enable_query_caching = get_config_variable(
            "EPSS_ENABLE_QUERY_CACHING",
            ["epss_connector", "epss_enable_query_caching"],
            self.load,
            default=False
        )

        # Debugging configurations
        self.debug = get_config_variable(
            "DEBUG",
            ["epss_connector", "debug"],
            self.load,
            default=False
        )

        self.dry_run = get_config_variable(
            "DRY_RUN",
            ["epss_connector", "dry_run"],
            self.load,
            default=False
        )
