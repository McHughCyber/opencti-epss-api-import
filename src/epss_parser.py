"""
EPSS Data Parser for OpenCTI Connector

This module handles parsing of EPSS CSV and JSON data from FIRST.org.
"""

import csv
import gzip
from pathlib import Path
from typing import Dict, List, Optional, Tuple


class EPSSParser:
    """
    Parser for EPSS CSV and JSON data
    """

    def __init__(self, logger):
        """
        Initialize the EPSS parser
        
        Args:
            logger: Logger instance
        """
        self.logger = logger

    def _validate_epss_score(self, score: str) -> Optional[float]:
        """
        Validate and convert EPSS score
        
        Args:
            score: EPSS score as string
            
        Returns:
            Validated EPSS score as float or None
        """
        try:
            score_float = float(score)
            if 0.0 <= score_float <= 1.0:
                return score_float
            else:
                self.logger.warning(f"EPSS score out of range: {score_float}")
                return None
        except (ValueError, TypeError):
            self.logger.warning(f"Invalid EPSS score format: {score}")
            return None

    def _validate_percentile(self, percentile: str) -> Optional[float]:
        """
        Validate and convert percentile value
        
        Args:
            percentile: Percentile as string
            
        Returns:
            Validated percentile as float or None
        """
        try:
            percentile_float = float(percentile)
            if 0.0 <= percentile_float <= 1.0:
                return percentile_float
            else:
                self.logger.warning(f"Percentile out of range: {percentile_float}")
                return None
        except (ValueError, TypeError):
            self.logger.warning(f"Invalid percentile format: {percentile}")
            return None

    def _validate_cve_id(self, cve_id: str) -> bool:
        """
        Validate CVE ID format
        
        Args:
            cve_id: CVE identifier
            
        Returns:
            True if valid CVE ID format, False otherwise
        """
        if not cve_id or not isinstance(cve_id, str):
            return False
        
        # Basic CVE ID format validation (CVE-YYYY-NNNN)
        parts = cve_id.split('-')
        if len(parts) != 3:
            return False
        
        if parts[0] != 'CVE':
            return False
        
        try:
            year = int(parts[1])
            if year < 1999 or year > 2030:  # Reasonable year range
                return False
        except ValueError:
            return False
        
        try:
            number = int(parts[2])
            if number < 0:
                return False
        except ValueError:
            return False
        
        return True

    def parse_csv_file(self, csv_path: Path) -> Tuple[Dict[str, Dict[str, float]], int, int]:
        """
        Parse EPSS CSV file
        
        Args:
            csv_path: Path to CSV file (can be gzipped)
            
        Returns:
            Tuple of (epss_data, total_parsed, errors)
        """
        epss_data = {}
        total_parsed = 0
        errors = 0
        
        try:
            self.logger.info(f"Parsing EPSS CSV file: {csv_path.name}")
            
            # Open file (handle gzip if needed)
            if csv_path.suffix == '.gz':
                file_handle = gzip.open(csv_path, 'rt', encoding='utf-8')
            else:
                file_handle = open(csv_path, 'r', encoding='utf-8')
            
            with file_handle as f:
                # Skip comment lines (lines starting with #)
                lines = f.readlines()
                f.seek(0)
                
                # Find the actual CSV header line
                header_line = None
                for i, line in enumerate(lines):
                    if line.strip().startswith('#'):
                        continue  # Skip comment lines
                    if 'cve' in line.lower() and 'epss' in line.lower():
                        header_line = i
                        break
                
                if header_line is None:
                    self.logger.error("Could not find CSV header in EPSS file")
                    return epss_data, total_parsed, errors
                
                # Skip to the header line
                for _ in range(header_line):
                    f.readline()
                
                # Detect CSV format
                sample = f.read(1024)
                f.seek(0)
                
                # Skip to header line again
                for _ in range(header_line):
                    f.readline()
                
                # Check for header
                has_header = 'cve' in sample.lower()
                
                reader = csv.DictReader(f) if has_header else csv.reader(f)
                
                for row_num, row in enumerate(reader, start=1):
                    try:
                        if has_header:
                            # Dictionary reader
                            cve_id = row.get('cve', '').strip()
                            epss_score = row.get('epss', '').strip()
                            percentile = row.get('percentile', '').strip()
                        else:
                            # List reader - assume format: cve,epss,percentile,date
                            if len(row) < 3:
                                errors += 1
                                continue
                            
                            cve_id = row[0].strip()
                            epss_score = row[1].strip()
                            percentile = row[2].strip()
                        
                        # Validate CVE ID
                        if not self._validate_cve_id(cve_id):
                            errors += 1
                            if row_num <= 10:  # Log first few errors
                                self.logger.warning(f"Invalid CVE ID at line {row_num}: {cve_id}")
                            continue
                        
                        # Validate and convert scores
                        epss_float = self._validate_epss_score(epss_score)
                        percentile_float = self._validate_percentile(percentile)
                        
                        if epss_float is not None and percentile_float is not None:
                            epss_data[cve_id] = {
                                'epss': epss_float,
                                'percentile': percentile_float
                            }
                            total_parsed += 1
                        else:
                            errors += 1
                            if row_num <= 10:  # Log first few errors
                                self.logger.warning(f"Invalid scores at line {row_num}: CVE={cve_id}, EPSS={epss_score}, Percentile={percentile}")
                    
                    except Exception as e:
                        errors += 1
                        if row_num <= 10:  # Log first few errors
                            self.logger.warning(f"Error parsing line {row_num}: {e}")
                        continue
                    
                    # Progress logging for large files
                    if row_num % 10000 == 0:
                        self.logger.debug(f"Parsed {row_num:,} rows...")
            
            self.logger.info(f"CSV parsing completed: {total_parsed:,} valid records, {errors:,} errors")
            
        except FileNotFoundError:
            self.logger.error(f"CSV file not found: {csv_path}")
            return {}, 0, 0
        except Exception as e:
            self.logger.error(f"Error parsing CSV file: {e}")
            return {}, 0, 0
        
        return epss_data, total_parsed, errors

    def parse_json_data(self, json_data: Dict) -> Tuple[Dict[str, Dict[str, float]], int, int]:
        """
        Parse EPSS JSON data from API
        
        Args:
            json_data: JSON data from EPSS API
            
        Returns:
            Tuple of (epss_data, total_parsed, errors)
        """
        epss_data = {}
        total_parsed = 0
        errors = 0
        
        try:
            if 'data' not in json_data:
                self.logger.error("Invalid JSON format: missing 'data' field")
                return {}, 0, 0
            
            data_list = json_data['data']
            if not isinstance(data_list, list):
                self.logger.error("Invalid JSON format: 'data' field is not a list")
                return {}, 0, 0
            
            self.logger.info(f"Parsing EPSS JSON data: {len(data_list)} records")
            
            for item in data_list:
                try:
                    if not isinstance(item, dict):
                        errors += 1
                        continue
                    
                    cve_id = item.get('cve', '').strip()
                    epss_score = str(item.get('epss', '')).strip()
                    percentile = str(item.get('percentile', '')).strip()
                    
                    # Validate CVE ID
                    if not self._validate_cve_id(cve_id):
                        errors += 1
                        continue
                    
                    # Validate and convert scores
                    epss_float = self._validate_epss_score(epss_score)
                    percentile_float = self._validate_percentile(percentile)
                    
                    if epss_float is not None and percentile_float is not None:
                        epss_data[cve_id] = {
                            'epss': epss_float,
                            'percentile': percentile_float
                        }
                        total_parsed += 1
                    else:
                        errors += 1
                
                except Exception as e:
                    errors += 1
                    self.logger.warning(f"Error parsing JSON item: {e}")
                    continue
            
            self.logger.info(f"JSON parsing completed: {total_parsed:,} valid records, {errors:,} errors")
            
        except Exception as e:
            self.logger.error(f"Error parsing JSON data: {e}")
            return {}, 0, 0
        
        return epss_data, total_parsed, errors

    def get_statistics(self, epss_data: Dict[str, Dict[str, float]]) -> Dict[str, float]:
        """
        Calculate statistics for EPSS data
        
        Args:
            epss_data: Parsed EPSS data
            
        Returns:
            Dictionary with statistics
        """
        if not epss_data:
            return {}
        
        epss_scores = [data['epss'] for data in epss_data.values()]
        percentiles = [data['percentile'] for data in epss_data.values()]
        
        stats = {
            'total_cves': len(epss_data),
            'epss_min': min(epss_scores),
            'epss_max': max(epss_scores),
            'epss_avg': sum(epss_scores) / len(epss_scores),
            'avg_epss_score': sum(epss_scores) / len(epss_scores),  # Alias for compatibility
            'percentile_min': min(percentiles),
            'percentile_max': max(percentiles),
            'percentile_avg': sum(percentiles) / len(percentiles)
        }
        
        # Count CVEs by EPSS score ranges
        high_risk = sum(1 for score in epss_scores if score >= 0.7)
        medium_risk = sum(1 for score in epss_scores if 0.3 <= score < 0.7)
        low_risk = sum(1 for score in epss_scores if score < 0.3)
        
        stats.update({
            'high_risk_cves': high_risk,
            'medium_risk_cves': medium_risk,
            'low_risk_cves': low_risk,
            'high_risk_percentage': (high_risk / len(epss_data)) * 100,
            'medium_risk_percentage': (medium_risk / len(epss_data)) * 100,
            'low_risk_percentage': (low_risk / len(epss_data)) * 100
        })
        
        return stats
