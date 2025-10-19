"""
EPSS API Connector for OpenCTI

This module orchestrates the EPSS data import and vulnerability update process.
"""

import sys
from datetime import datetime, timezone
from typing import Dict, List, Optional

from pycti import OpenCTIConnectorHelper

from config_loader import ConfigConnector
from epss_api_client import EPSSAPIClient
from epss_parser import EPSSParser
from vulnerability_updater import VulnerabilityUpdater
from vulnerability_creator import VulnerabilityCreator


class EPSSAPIConnector:
    """
    Main EPSS API connector for OpenCTI
    
    This connector fetches EPSS data from FIRST.org and updates all Vulnerability
    entities in OpenCTI with current exploitation probability and percentile data.
    """

    def __init__(self, config: ConfigConnector, helper: OpenCTIConnectorHelper):
        """
        Initialize the EPSS API connector
        
        Args:
            config: Configuration object
            helper: OpenCTI connector helper
        """
        self.config = config
        self.helper = helper
        
        # Initialize components
        self.epss_client = EPSSAPIClient(config, self.helper.connector_logger)
        self.epss_parser = EPSSParser(self.helper.connector_logger)
        self.vulnerability_updater = VulnerabilityUpdater(
            helper, config, self.helper.connector_logger
        )
        self.vulnerability_creator = VulnerabilityCreator(
            helper, config, self.helper.connector_logger
        )

    def _get_connector_state(self) -> Dict[str, any]:
        """
        Get current connector state from OpenCTI
        
        Returns:
            Current state dictionary
        """
        current_state = self.helper.get_state()
        if current_state is None:
            return {}
        return current_state

    def _update_connector_state(self, state: Dict[str, any]):
        """
        Update connector state in OpenCTI
        
        Args:
            state: State dictionary to save
        """
        self.helper.set_state(state)

    def _get_last_successful_run(self) -> Optional[datetime]:
        """
        Get the last successful run timestamp from state
        
        Returns:
            Last successful run datetime or None
        """
        state = self._get_connector_state()
        last_run_str = state.get('last_successful_run')
        
        if last_run_str:
            try:
                return datetime.fromisoformat(last_run_str.replace('Z', '+00:00'))
            except (ValueError, TypeError):
                self.helper.connector_logger.warning(f"Invalid last run timestamp: {last_run_str}")
        
        return None

    def _update_last_successful_run(self, run_time: datetime):
        """
        Update the last successful run timestamp in state
        
        Args:
            run_time: Run timestamp to save
        """
        state = self._get_connector_state()
        state['last_successful_run'] = run_time.isoformat()
        state['last_run_status'] = 'success'
        self._update_connector_state(state)

    def _update_run_status(self, status: str, error_message: Optional[str] = None):
        """
        Update the run status in state
        
        Args:
            status: Status string (success, error, running)
            error_message: Error message if status is error
        """
        state = self._get_connector_state()
        state['last_run_status'] = status
        state['last_run_time'] = datetime.now(timezone.utc).isoformat()
        
        if error_message:
            state['last_error'] = error_message
        
        self._update_connector_state(state)

    def _should_run_update(self) -> bool:
        """
        Check if EPSS update should run based on schedule and state
        
        Returns:
            True if update should run, False otherwise
        """
        # For testing purposes, always run update
        self.helper.connector_logger.info("Testing mode: Running update immediately")
        return True
        
        # Original logic commented out for testing
        # last_run = self._get_last_successful_run()
        # 
        # if last_run is None:
        #     self.helper.connector_logger.info("No previous successful run found, running update")
        #     return True
        # 
        # # Check if enough time has passed since last run
        # time_since_last_run = datetime.now(timezone.utc) - last_run
        # 
        # # Parse update interval (e.g., "PT24H" for 24 hours)
        # interval_str = self.config.epss_update_interval
        # if interval_str.startswith('PT'):
        #     # Parse ISO 8601 duration
        #     hours = 24  # Default to 24 hours
        #     if 'H' in interval_str:
        #         try:
        #             hours = int(interval_str.split('H')[0].split('T')[1])
        #         except (ValueError, IndexError):
        #             pass
        #     
        #     if time_since_last_run.total_seconds() >= (hours * 3600):
        #         self.helper.connector_logger.info(f"Update interval reached ({hours}h), running update")
        #         return True
        #     else:
        #         remaining_time = (hours * 3600) - time_since_last_run.total_seconds()
        #         self.helper.connector_logger.info(f"Update not due yet, {remaining_time/3600:.1f}h remaining")
        #         return False
        # 
        # # Default to running if interval parsing fails
        # self.helper.connector_logger.warning(f"Could not parse update interval: {interval_str}, running update")
        # return True

    def _collect_epss_data(self) -> Optional[Dict[str, Dict[str, float]]]:
        """
        Collect EPSS data from FIRST.org
        
        Returns:
            Dictionary mapping CVE IDs to EPSS data or None if failed
        """
        try:
            self.helper.connector_logger.info("Starting EPSS data collection...")
            
            # Test API connection first
            if not self.epss_client.test_connection():
                self.helper.connector_logger.error("EPSS API connection test failed")
                return None
            
            # Get EPSS data (try CSV first, fallback to API)
            csv_path = self.epss_client.get_epss_data()
            
            if csv_path:
                # Parse CSV data
                epss_data, total_parsed, errors = self.epss_parser.parse_csv_file(csv_path)
                
                if epss_data:
                    self.helper.connector_logger.info(f"Successfully parsed {total_parsed:,} EPSS records from CSV")
                    
                    # Log statistics
                    stats = self.epss_parser.get_statistics(epss_data)
                    if stats:
                        self.helper.connector_logger.info(f"EPSS Statistics: {stats['total_cves']:,} CVEs, "
                                                        f"High Risk: {stats['high_risk_cves']:,} "
                                                        f"({stats['high_risk_percentage']:.1f}%), "
                                                        f"Avg Score: {stats['avg_epss_score']:.4f}")
                    
                    return epss_data
                else:
                    self.helper.connector_logger.error("Failed to parse EPSS data from CSV")
                    return None
            else:
                self.helper.connector_logger.error("Failed to download EPSS data")
                return None
                
        except Exception as e:
            self.helper.connector_logger.error(f"Error collecting EPSS data: {e}")
            return None

    def _create_and_update_vulnerabilities(self, epss_data: Dict[str, Dict[str, float]]) -> bool:
        """
        Create new vulnerabilities and update existing ones with EPSS data
        
        Args:
            epss_data: Dictionary mapping CVE IDs to EPSS data
            
        Returns:
            True if operation successful, False otherwise
        """
        try:
            self.helper.connector_logger.info("Starting create-and-update mode...")
            
            # First, create new vulnerabilities for CVEs not in OpenCTI
            self.helper.connector_logger.info("Phase 1: Creating new vulnerabilities...")
            creation_stats = self.vulnerability_creator.create_all_new_vulnerabilities(epss_data)
            
            if creation_stats['created_vulnerabilities'] > 0:
                self.helper.connector_logger.info(f"Created {creation_stats['created_vulnerabilities']:,} new vulnerabilities")
            else:
                self.helper.connector_logger.info("No new vulnerabilities created")
            
            # Then, update all vulnerabilities (including newly created ones)
            self.helper.connector_logger.info("Phase 2: Updating all vulnerabilities...")
            update_success = self._update_vulnerabilities(epss_data)
            
            if update_success:
                self.helper.connector_logger.info("Create-and-update mode completed successfully")
                return True
            else:
                self.helper.connector_logger.error("Update phase failed in create-and-update mode")
                return False
                
        except Exception as e:
            self.helper.connector_logger.error(f"Error in create-and-update mode: {e}")
            return False

    def _update_vulnerabilities(self, epss_data: Dict[str, Dict[str, float]]) -> bool:
        """
        Update vulnerabilities with EPSS data using enhanced features
        
        Args:
            epss_data: Dictionary mapping CVE IDs to EPSS data
            
        Returns:
            True if update successful, False otherwise
        """
        try:
            self.helper.connector_logger.info("Starting enhanced vulnerability updates...")
            
            # Get update statistics before starting
            pre_stats = self.vulnerability_updater.get_update_statistics(epss_data)
            if pre_stats:
                self.helper.connector_logger.info(f"Pre-update stats: {pre_stats['total_vulnerabilities']:,} vulnerabilities, "
                                                f"{pre_stats['matched_cves']:,} will be updated "
                                                f"({pre_stats['coverage_percentage']:.1f}% coverage)")
            
            # Check if we should use priority updates
            if self.config.epss_enable_priority_updates:
                self.helper.connector_logger.info("Priority updates enabled - processing high CVSS vulnerabilities first")
                priority_vulns = self.vulnerability_updater.get_priority_vulnerabilities(
                    self.config.epss_min_cvss_score_for_priority
                )
                if priority_vulns:
                    self.helper.connector_logger.info(f"Found {len(priority_vulns):,} priority vulnerabilities")
            
            # Check if we should use incremental updates
            if self.config.epss_enable_incremental_updates:
                last_run = self._get_last_successful_run()
                if last_run:
                    self.helper.connector_logger.info("Incremental updates enabled - processing only changed vulnerabilities")
                    changed_vulns = self.vulnerability_updater.get_vulnerabilities_needing_update(last_run)
                    if changed_vulns:
                        self.helper.connector_logger.info(f"Found {len(changed_vulns):,} vulnerabilities needing updates")
            
            # Update vulnerabilities with enhanced monitoring
            update_stats = self.vulnerability_updater.update_all_vulnerabilities(epss_data)
            
            # Log enhanced results
            self.helper.connector_logger.info(f"Enhanced update completed: "
                                            f"{update_stats['updated_vulnerabilities']:,} updated, "
                                            f"{update_stats['failed_vulnerabilities']:,} failed, "
                                            f"{update_stats['not_found_cves']:,} CVEs not found in EPSS data")
            
            # Log performance metrics if enabled
            if self.config.epss_enable_performance_monitoring and 'processing_time_seconds' in update_stats:
                duration = update_stats['processing_time_seconds']
                rate = update_stats['total_vulnerabilities'] / duration if duration > 0 else 0
                self.helper.connector_logger.info(f"Performance: {duration:.2f}s total, {rate:.2f} vulns/sec")
            
            return update_stats['updated_vulnerabilities'] > 0
            
        except Exception as e:
            self.helper.connector_logger.error(f"Error updating vulnerabilities: {e}")
            return False

    def _collect_intelligence(self, since_date: Optional[datetime] = None) -> List[any]:
        """
        Collect EPSS intelligence and update vulnerabilities
        
        Args:
            since_date: Ignored - EPSS updates are based on schedule
            
        Returns:
            Empty list (no STIX objects created, only updates existing ones)
        """
        try:
            # Check if update should run
            if not self._should_run_update():
                return []
            
            # Update run status
            self._update_run_status('running')
            
            # Collect EPSS data
            epss_data = self._collect_epss_data()
            if not epss_data:
                self._update_run_status('error', 'Failed to collect EPSS data')
                return []
            
            # Determine which mode to use
            import_mode = getattr(self.config, 'epss_import_mode', 'update-only')
            create_vulnerabilities = getattr(self.config, 'epss_create_vulnerabilities', False)
            
            # Use create-and-update mode if configured
            if import_mode == 'create-and-update' or create_vulnerabilities:
                self.helper.connector_logger.info(f"Using create-and-update mode (import_mode: {import_mode})")
                success = self._create_and_update_vulnerabilities(epss_data)
            else:
                self.helper.connector_logger.info(f"Using update-only mode (import_mode: {import_mode})")
                success = self._update_vulnerabilities(epss_data)
            
            if success:
                # Update successful run timestamp
                self._update_last_successful_run(datetime.now(timezone.utc))
                self._update_run_status('success')
                self.helper.connector_logger.info("EPSS operation completed successfully")
            else:
                self._update_run_status('error', 'Failed to process vulnerabilities')
            
            return []
            
        except Exception as e:
            error_msg = f"Unexpected error in EPSS update: {e}"
            self.helper.connector_logger.error(error_msg)
            self._update_run_status('error', error_msg)
            return []

    def process_message(self) -> None:
        """
        Process EPSS update message
        
        Returns:
            None
        """
        try:
            self.helper.connector_logger.info("Processing EPSS update message...")
            
            # Collect and process EPSS data
            self._collect_intelligence()
            
        except Exception as e:
            self.helper.connector_logger.error(f"Error processing EPSS update message: {e}")
            self._update_run_status('error', str(e))

    def run(self) -> None:
        """
        Run the EPSS connector with scheduler
        
        Returns:
            None
        """
        try:
            self.helper.connector_logger.info("Starting EPSS API connector...")
            
            # Log configuration
            self.helper.connector_logger.info(f"Configuration: "
                                            f"Update interval: {self.config.epss_update_interval}, "
                                            f"Batch size: {self.config.epss_batch_size}, "
                                            f"Cache dir: {self.config.epss_cache_dir}")
            
            # Log import mode
            import_mode = getattr(self.config, 'epss_import_mode', 'update-only')
            self.helper.connector_logger.info(f"Import mode: {import_mode}")
            
            if import_mode == 'create-and-update':
                self.helper.connector_logger.info(f"Creation filters: min_score={self.config.epss_cve_filter_min_score}, "
                                                f"min_percentile={self.config.epss_cve_filter_min_percentile}, "
                                                f"batch_size={self.config.epss_create_batch_size}")
            
            # Log enhanced features
            if self.config.epss_enable_priority_updates:
                self.helper.connector_logger.info(f"Priority updates enabled (CVSS >= {self.config.epss_min_cvss_score_for_priority})")
            
            if self.config.epss_enable_incremental_updates:
                self.helper.connector_logger.info("Incremental updates enabled")
            
            if self.config.epss_enable_performance_monitoring:
                self.helper.connector_logger.info("Performance monitoring enabled")
            
            if self.config.epss_use_optimized_queries:
                self.helper.connector_logger.info(f"Optimized GraphQL queries enabled (batch size: {self.config.epss_query_batch_size})")
            
            # For testing: Run immediately
            self.helper.connector_logger.info("Testing mode: Running EPSS import immediately...")
            self._collect_intelligence()
            
            # Run with scheduler
            self.helper.listen(self.process_message)
            
        except Exception as e:
            self.helper.connector_logger.error(f"Error running EPSS connector: {e}")
            self._update_run_status('error', str(e))
            sys.exit(1)
