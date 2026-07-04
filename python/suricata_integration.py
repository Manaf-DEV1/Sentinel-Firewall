#!/usr/bin/env python3
# ============================================================================
#  SentinelFirewall v4
#  Created by: Manaf AL-Dulaimi
#  © 2026 Manaf AL-Dulaimi. All rights reserved.
# ============================================================================

"""
Suricata IDS/IPS Integration Module for SentinelFirewall
Provides advanced intrusion detection and prevention capabilities:
- Suricata EVE.JSON log monitoring
- Real-time alert processing
- Custom rule management
- Automatic blocking based on signatures
- Threat intelligence feed integration
- Performance monitoring and tuning
"""
import json
import subprocess
import threading
import time
import os
import socket
import hashlib
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any
from collections import defaultdict, deque
import logging
import re
import gzip
try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('SuricataIntegration')
class SuricataIntegration:
    """Main class for Suricata IDS/IPS integration."""
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.running = False
        self.monitor_thread = None
        self.stats_thread = None
        self.eve_log_path = self.config.get('eve_log_path', '/var/log/suricata/eve.json')
        self.alert_log_path = self.config.get('alert_log_path', '/var/log/suricata/fast.log')
        self.suricata_config_path = self.config.get('suricata_config', '/etc/suricata/suricata.yaml')
        self.rules_dir = self.config.get('rules_dir', '/etc/suricata/rules')
        self.sentinel_host = self.config.get('sentinel_host', '127.0.0.1')
        self.sentinel_port = self.config.get('sentinel_port', 8765)
        self.alerts = deque(maxlen=10000)
        self.alert_stats = defaultdict(int)
        self.blocked_signatures = set()
        self.threat_feeds = self.config.get('threat_feeds', [
            'https://rules.emergingthreats.net/blockrules/compromised-ips.txt',
            'https://www.spamhaus.org/drop/drop.txt',
        ])
        self.threat_ips = set()
        self.metrics = {
            'alerts_processed': 0,
            'alerts_blocked': 0,
            'signatures_loaded': 0,
            'threat_feeds_updated': 0,
            'last_alert_time': None,
            'top_signatures': defaultdict(int),
            'top_sources': defaultdict(int),
            'top_destinations': defaultdict(int),
        }
        self.alert_rates = defaultdict(lambda: deque(maxlen=100))
        self.block_rate_limit = 100
        self.block_cooldown = 300
        self.suricata_process = None
        logger.info("SuricataIntegration initialized")
    def start(self) -> bool:
        """Start the Suricata integration."""
        if self.running:
            logger.warning("SuricataIntegration already running")
            return False
        self.running = True
        if not self._check_suricata_installed():
            logger.error("Suricata is not installed")
            self.running = False
            return False
        self._ensure_directories()
        self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.monitor_thread.start()
        self.stats_thread = threading.Thread(target=self._stats_loop, daemon=True)
        self.stats_thread.start()
        self.update_threat_feeds()
        logger.info("SuricataIntegration started successfully")
        return True
    def stop(self):
        """Stop the Suricata integration."""
        if not self.running:
            return
        self.running = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        if self.stats_thread:
            self.stats_thread.join(timeout=5)
        logger.info("SuricataIntegration stopped")
    def _check_suricata_installed(self) -> bool:
        """Check if Suricata is installed."""
        try:
            result = subprocess.run(
                ['suricata', '--build-info'],
                capture_output=True,
                text=True,
                timeout=10
            )
            return result.returncode == 0
        except (subprocess.SubprocessError, FileNotFoundError):
            return False
    def _ensure_directories(self):
        """Ensure required directories exist."""
        directories = [
            '/var/log/suricata',
            '/var/lib/suricata',
            self.rules_dir
        ]
        for directory in directories:
            Path(directory).mkdir(parents=True, exist_ok=True)
    def _monitor_loop(self):
        """Main monitoring loop for EVE.JSON."""
        eve_file = None
        last_position = 0
        while self.running:
            try:
                if not os.path.exists(self.eve_log_path):
                    time.sleep(1)
                    continue
                if eve_file is None or eve_file.closed:
                    try:
                        eve_file = open(self.eve_log_path, 'r', buffering=1)
                        eve_file.seek(0, 2)
                        last_position = eve_file.tell()
                    except PermissionError:
                        logger.error(f"Permission denied reading {self.eve_log_path}")
                        time.sleep(5)
                        continue
                line = eve_file.readline()
                if not line:
                    time.sleep(0.1)
                    continue
                last_position = eve_file.tell()
                try:
                    event = json.loads(line)
                    self._process_eve_event(event)
                except json.JSONDecodeError:
                    continue
            except Exception as e:
                logger.error(f"Monitor loop error: {e}")
                time.sleep(1)
                eve_file = None
    def _process_eve_event(self, event: Dict):
        """Process an EVE.JSON event."""
        event_type = event.get('event_type')
        if event_type == 'alert':
            self._process_alert(event)
        elif event_type == 'flow':
            self._process_flow(event)
        elif event_type == 'netflow':
            self._process_netflow(event)
        elif event_type == 'dns':
            self._process_dns(event)
        elif event_type == 'http':
            self._process_http(event)
        elif event_type == 'tls':
            self._process_tls(event)
        elif event_type == 'ssh':
            self._process_ssh(event)
    def _process_alert(self, event: Dict):
        """Process an alert event."""
        alert = event.get('alert', {})
        if not alert:
            return
        alert_data = {
            'timestamp': event.get('timestamp'),
            'signature_id': alert.get('signature_id'),
            'gid': alert.get('gid'),
            'signature': alert.get('signature'),
            'category': alert.get('category'),
            'severity': alert.get('severity'),
            'src_ip': event.get('src_ip'),
            'src_port': event.get('src_port'),
            'dest_ip': event.get('dest_ip'),
            'dest_port': event.get('dest_port'),
            'proto': event.get('proto'),
            'app_proto': event.get('app_proto'),
        }
        self.alerts.append(alert_data)
        self.metrics['alerts_processed'] += 1
        self.metrics['last_alert_time'] = datetime.now().isoformat()
        self.alert_stats['total'] += 1
        self.alert_stats[alert.get('category', 'Unknown')] += 1
        self.metrics['top_signatures'][alert.get('signature', 'Unknown')] += 1
        self.metrics['top_sources'][alert_data['src_ip']] += 1
        self.metrics['top_destinations'][alert_data['dest_ip']] += 1
        severity = alert.get('severity', 0)
        if severity >= 2:
            self._handle_suspicious_alert(alert_data)
        logger.info(f"Alert: {alert.get('signature')} from {alert_data['src_ip']}")
    def _process_flow(self, event: Dict):
        """Process a flow event."""
        pass
    def _process_netflow(self, event: Dict):
        """Process a netflow event."""
        pass
    def _process_dns(self, event: Dict):
        """Process a DNS event."""
        dns_data = event.get('dns', {})
        query = dns_data.get('query', [])
        if query:
            domain = query[0].get('name', '')
            if self._is_malicious_domain(domain):
                logger.warning(f"Malicious DNS query: {domain}")
    def _process_http(self, event: Dict):
        """Process an HTTP event."""
        http_data = event.get('http', {})
        hostname = http_data.get('hostname')
        url = http_data.get('url')
        if hostname and url:
            full_url = f"http://{hostname}{url}"
            if self._check_suspicious_url(full_url):
                logger.warning(f"Suspicious HTTP request: {full_url}")
    def _process_tls(self, event: Dict):
        """Process a TLS event."""
        tls_data = event.get('tls', {})
        sni = tls_data.get('sni')
        if sni:
            if self._is_malicious_domain(sni):
                logger.warning(f"TLS connection to malicious domain: {sni}")
    def _process_ssh(self, event: Dict):
        """Process an SSH event."""
        ssh_data = event.get('ssh', {})
        client = ssh_data.get('client', {})
        server = ssh_data.get('server', {})
        if event.get('event_type') == 'alert':
            logger.warning(f"SSH security alert detected")
    def _handle_suspicious_alert(self, alert_data: Dict):
        """Handle a suspicious alert based on severity."""
        src_ip = alert_data['src_ip']
        severity = alert_data['severity']
        score = min(100, severity * 20 + self._get_ip_reputation_score(src_ip))
        if score >= 70:
            if self._check_block_rate_limit():
                self._block_ip(src_ip, alert_data['signature'])
                self.metrics['alerts_blocked'] += 1
        self._send_to_sentinel(alert_data, score)
    def _get_ip_reputation_score(self, ip: str) -> int:
        """Get IP reputation score from threat feeds."""
        if ip in self.threat_ips:
            return 50
        if ip in self.alert_rates:
            alert_count = len(self.alert_rates[ip])
            if alert_count > 10:
                return min(50, alert_count * 5)
        return 0
    def _is_malicious_domain(self, domain: str) -> bool:
        """Check if domain is in threat feeds."""
        domain_lower = domain.lower()
        malicious_patterns = [
            'ransomware',
            'malware',
            'phishing',
            'c2server',
            'pony',
            'zeus',
            'emotet',
            'trickbot',
            'qakbot',
        ]
        for pattern in malicious_patterns:
            if pattern in domain_lower:
                return True
        return False
    def _check_suspicious_url(self, url: str) -> bool:
        """Check URL for suspicious patterns."""
        suspicious_patterns = [
            r'\.\./',
            r'<script',
            r'eval\s*\(',
            r'union\s+select',
        ]
        for pattern in suspicious_patterns:
            if re.search(pattern, url, re.IGNORECASE):
                return True
        return False
    def _check_block_rate_limit(self) -> bool:
        """Check if we're within block rate limit."""
        current_minute = int(time.time() / 60)
        if not hasattr(self, '_blocks_this_minute'):
            self._blocks_this_minute = {}
        blocks = self._blocks_this_minute.get(current_minute, 0)
        if blocks >= self.block_rate_limit:
            return False
        self._blocks_this_minute[current_minute] = blocks + 1
        return True
    def _block_ip(self, ip: str, reason: str):
        """Block an IP address."""
        if ip in self.blocked_signatures:
            return
        try:
            subprocess.run(
                ['iptables', '-I', 'INPUT', '-s', ip, '-j', 'DROP'],
                check=False,
                capture_output=True
            )
            self.blocked_signatures.add(ip)
            self._schedule_unblock(ip)
            logger.info(f"Blocked IP {ip}: {reason}")
        except subprocess.SubprocessError as e:
            logger.error(f"Failed to block IP {ip}: {e}")
    def _schedule_unblock(self, ip: str):
        """Schedule automatic unblock after cooldown."""
        def delayed_unblock():
            time.sleep(self.block_cooldown)
            self._unblock_ip(ip)
        thread = threading.Thread(target=delayed_unblock, daemon=True)
        thread.start()
    def _unblock_ip(self, ip: str):
        """Unblock an IP address."""
        if ip not in self.blocked_signatures:
            return
        try:
            subprocess.run(
                ['iptables', '-D', 'INPUT', '-s', ip, '-j', 'DROP'],
                check=False,
                capture_output=True
            )
            self.blocked_signatures.discard(ip)
            logger.info(f"Unblocked IP {ip}")
        except subprocess.SubprocessError as e:
            logger.error(f"Failed to unblock IP {ip}: {e}")
    def _send_to_sentinel(self, alert_data: Dict, score: int):
        """Send alert to SentinelFirewall engine."""
        if not HAS_REQUESTS:
            return
        try:
            data = {
                'type': 'ids_alert',
                'data': alert_data,
                'score': score,
                'timestamp': datetime.now().isoformat()
            }
            requests.post(
                f'http://{self.sentinel_host}:{self.sentinel_port}/internal/alert',
                json=data,
                timeout=5
            )
        except requests.RequestException:
            pass
    def _stats_loop(self):
        """Periodic statistics collection."""
        while self.running:
            time.sleep(60)
            current_time = time.time()
            for ip in list(self.alert_rates.keys()):
                rates = self.alert_rates[ip]
                while rates and rates[0] < current_time - 3600:
                    rates.popleft()
                if not rates:
                    del self.alert_rates[ip]
            logger.info(f"Stats: {self.metrics['alerts_processed']} alerts processed, "
                       f"{self.metrics['alerts_blocked']} blocked")
    def update_threat_feeds(self):
        """Update threat intelligence feeds."""
        logger.info("Updating threat intelligence feeds...")
        for feed_url in self.threat_feeds:
            try:
                if not HAS_REQUESTS:
                    continue
                response = requests.get(feed_url, timeout=30)
                if response.status_code == 200:
                    for line in response.text.splitlines():
                        line = line.strip()
                        if line and not line.startswith('#'):
                            if line.startswith('127.'):
                                continue
                            ip = line.split(';')[0].strip()
                            try:
                                socket.inet_aton(ip)
                                self.threat_ips.add(ip)
                            except socket.error:
                                continue
                    self.metrics['threat_feeds_updated'] += 1
                    logger.info(f"Updated threat feed: {feed_url}")
            except Exception as e:
                logger.error(f"Failed to update feed {feed_url}: {e}")
        logger.info(f"Total threat IPs loaded: {len(self.threat_ips)}")
    def load_custom_rules(self, rules: List[str]):
        """Load custom Suricata rules."""
        rules_file = Path(self.rules_dir) / 'sentinel.rules'
        try:
            with open(rules_file, 'w') as f:
                for rule in rules:
                    if rule.strip() and not rule.startswith('#'):
                        f.write(rule + '\n')
            self.reload_rules()
            logger.info(f"Loaded {len(rules)} custom rules")
        except IOError as e:
            logger.error(f"Failed to write custom rules: {e}")
    def reload_rules(self):
        """Reload Suricata rules without restart."""
        try:
            if self.suricata_process:
                self.suricata_process.send_signal(subprocess.signal.SIGUSR1)
            logger.info("Suricata rules reloaded")
        except Exception as e:
            logger.error(f"Failed to reload rules: {e}")
    def get_alerts(self, limit: int = 100, severity_filter: Optional[int] = None) -> List[Dict]:
        """Get recent alerts."""
        alerts = list(self.alerts)
        if severity_filter is not None:
            alerts = [a for a in alerts if a.get('severity') == severity_filter]
        return alerts[-limit:]
    def get_statistics(self) -> Dict:
        """Get current statistics."""
        return {
            **self.metrics,
            'blocked_ips': len(self.blocked_signatures),
            'threat_ips_loaded': len(self.threat_ips),
            'queue_size': len(self.alerts),
        }
    def enable_ips_mode(self, interface: str = 'auto') -> bool:
        """Enable Suricata in IPS mode (inline)."""
        try:
            if self.suricata_process:
                self.suricata_process.terminate()
                self.suricata_process.wait(timeout=10)
            cmd = [
                'suricata',
                '-c', self.suricata_config_path,
                '-i', interface,
                '--init-errors-fatal',
                '-l', '/var/log/suricata'
            ]
            self.suricata_process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            logger.info(f"Suricata IPS mode enabled on {interface}")
            return True
        except Exception as e:
            logger.error(f"Failed to enable IPS mode: {e}")
            return False
    def disable_ips_mode(self):
        """Disable Suricata IPS mode."""
        if self.suricata_process:
            self.suricata_process.terminate()
            self.suricata_process.wait(timeout=10)
            self.suricata_process = None
        logger.info("Suricata IPS mode disabled")
class ThreatIntelFeed:
    """Manages threat intelligence feeds."""
    def __init__(self, cache_dir: str = '/var/lib/suricata/intel'):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.feeds: Dict[str, Dict] = {}
    def add_feed(self, name: str, url: str, feed_type: str = 'ip'):
        """Add a threat intelligence feed."""
        self.feeds[name] = {
            'url': url,
            'type': feed_type,
            'last_update': None,
            'entries': set()
        }
    def update_feeds(self) -> int:
        """Update all configured feeds."""
        total_entries = 0
        for name, feed in self.feeds.items():
            try:
                entries = self._fetch_feed(feed['url'])
                feed['entries'].update(entries)
                feed['last_update'] = datetime.now()
                total_entries += len(entries)
            except Exception as e:
                logger.error(f"Failed to update feed {name}: {e}")
        return total_entries
    def _fetch_feed(self, url: str) -> set:
        """Fetch a single feed."""
        if not HAS_REQUESTS:
            return set()
        entries = set()
        try:
            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                for line in response.text.splitlines():
                    line = line.strip()
                    if line and not line.startswith('#'):
                        entry = line.split(';')[0].strip()
                        entries.add(entry)
        except requests.RequestException as e:
            logger.error(f"Failed to fetch feed: {e}")
        return entries
    def check_ip(self, ip: str) -> Tuple[bool, str]:
        """Check if IP is in any threat feed."""
        if ip in self.feeds.get('ip_blacklist', {}).get('entries', set()):
            return True, 'IP Blacklist'
        for name, feed in self.feeds.items():
            if ip in feed.get('entries', set()):
                return True, name
        return False, ''
    def check_domain(self, domain: str) -> Tuple[bool, str]:
        """Check if domain is in any threat feed."""
        domain_lower = domain.lower()
        for name, feed in self.feeds.items():
            if feed.get('type') == 'domain':
                for entry in feed.get('entries', set()):
                    if entry in domain_lower or domain_lower.endswith('.' + entry):
                        return True, name
        return False, ''
if __name__ == '__main__':
    config = {
        'eve_log_path': '/var/log/suricata/eve.json',
        'sentinel_host': '127.0.0.1',
        'sentinel_port': 8765,
    }
    suricata = SuricataIntegration(config)
    if suricata.start():
        print("Suricata integration started")
        try:
            while True:
                time.sleep(10)
                stats = suricata.get_statistics()
                print(f"Stats: {stats}")
        except KeyboardInterrupt:
            pass
        finally:
            suricata.stop()