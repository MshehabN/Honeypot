#!/usr/bin/env python3
# Simple honeypot server - logs connection attempts

import socket
import threading
import json
import logging
from datetime import datetime
from typing import Dict
import configparser
import os

# setup logging
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] [%(levelname)-8s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S',
    handlers=[
        logging.FileHandler('honeypot.log', encoding='utf-8'),
        logging.StreamHandler()
    ]
)

logger = logging.getLogger(__name__)


class HoneypotServer:
    # main server class - listens on ports and logs connections
    
    def __init__(self, config_file='config.ini'):
        self.config = configparser.ConfigParser()
        self.config.read(config_file)
        self.services = {}
        self.running = False
        self.logs = []
        self.log_file = self.config.get('logging', 'log_file', fallback='honeypot_connections.json')
        self._load_logs()
        
    def _load_logs(self):
        # load existing logs if any
        if os.path.exists(self.log_file):
            try:
                with open(self.log_file, 'r') as f:
                    self.logs = json.load(f)
            except Exception as e:
                logger.warning(f"Could not load logs: {e}")
                self.logs = []
    
    def _save_log(self, entry: Dict):
        # save log entry to file
        self.logs.append(entry)
        try:
            with open(self.log_file, 'w') as f:
                # only keep last 1000 to avoid huge files
                json.dump(self.logs[-1000:], f, indent=2)
        except Exception as e:
            logger.error(f"Could not save log: {e}")
    
    def log_connection(self, service: str, client_ip: str, client_port: int, data: bytes = b''):
        # log when someone connects
        timestamp = datetime.now().isoformat()
        entry = {
            'timestamp': timestamp,
            'service': service,
            'client_ip': client_ip,
            'client_port': client_port,
            'data_length': len(data),
            'data_preview': data[:100].decode('utf-8', errors='ignore') if data else ''
        }
        
        self._save_log(entry)
        logger.warning(f"[!] HONEYPOT TRIGGERED - Service: {service.upper():6s} | IP: {client_ip:15s} | Port: {client_port}")
        
        if self.config.getboolean('alerts', 'enable', fallback=True):
            self._send_alert(entry)
    
    def _send_alert(self, entry: Dict):
        # TODO: could add email/slack alerts here later
        logger.info(f"[ALERT] Connection from {entry['client_ip']} to {entry['service']}")
    
    def start_service(self, service_name: str, port: int, handler):
        # start listening on a port
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(('0.0.0.0', port))
            sock.listen(5)
            sock.settimeout(1.0)  # timeout so we can check if running flag changed
            
            self.services[service_name] = sock
            logger.info(f"[*] Started {service_name.upper():6s} honeypot listening on port {port}")
            
            while self.running:
                try:
                    client_sock, addr = sock.accept()
                    client_ip, client_port = addr
                    
                    # log it
                    self.log_connection(service_name, client_ip, client_port)
                    
                    # handle in separate thread so we can handle multiple connections
                    thread = threading.Thread(
                        target=handler,
                        args=(client_sock, client_ip, client_port, self)
                    )
                    thread.daemon = True
                    thread.start()
                    
                except socket.timeout:
                    continue
                except Exception as e:
                    logger.error(f"Error in {service_name} service: {e}")
                    
        except Exception as e:
            logger.error(f"Failed to start {service_name} on port {port}: {e}")
    
    def start(self):
        # start all the services
        self.running = True
        print("\n" + "="*70)
        print(" "*20 + "HONEYPOT SERVER STARTING")
        print("="*70 + "\n")
        logger.info("Starting Honeypot Server...")
        
        # services we can emulate
        services_config = {
            'ssh': (22, ssh_handler),
            'http': (80, http_handler),
            'ftp': (21, ftp_handler),
            'telnet': (23, telnet_handler),
            'mysql': (3306, mysql_handler),
            'redis': (6379, redis_handler),
        }
        
        threads = []
        for service_name, (default_port, handler) in services_config.items():
            if self.config.getboolean('services', service_name, fallback=True):
                port = self.config.getint('services', f'{service_name}_port', fallback=default_port)
                thread = threading.Thread(
                    target=self.start_service,
                    args=(service_name, port, handler)
                )
                thread.daemon = True
                thread.start()
                threads.append(thread)
        
        print("\n" + "-"*70)
        logger.info(f"Honeypot is RUNNING with {len(self.services)} active service(s)")
        print("-"*70)
        print("\nWaiting for connections... (Press Ctrl+C to stop)\n")
        return threads


# handlers for different services
def ssh_handler(client_sock, client_ip, client_port, honeypot):
    try:
        # send fake ssh banner
        client_sock.send(b"SSH-2.0-OpenSSH_7.4\r\n")
        
        data = b''
        client_sock.settimeout(5.0)
        try:
            data = client_sock.recv(1024)
        except:
            pass
        
        honeypot.log_connection('ssh', client_ip, client_port, data)
        client_sock.close()
    except Exception as e:
        logger.error(f"SSH handler error: {e}")


def http_handler(client_sock, client_ip, client_port, honeypot):
    try:
        data = b''
        client_sock.settimeout(5.0)
        try:
            data = client_sock.recv(4096)
        except:
            pass
        
        honeypot.log_connection('http', client_ip, client_port, data)
        
        # send a fake response so it looks like a real server
        response = b"""HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n
        <html><body><h1>Welcome</h1><p>Server is running...</p></body></html>
        """
        client_sock.send(response)
        client_sock.close()
    except Exception as e:
        logger.error(f"HTTP handler error: {e}")


def ftp_handler(client_sock, client_ip, client_port, honeypot):
    try:
        client_sock.send(b"220 Welcome to FTP Server\r\n")
        
        data = b''
        client_sock.settimeout(5.0)
        try:
            data = client_sock.recv(1024)
        except:
            pass
        
        honeypot.log_connection('ftp', client_ip, client_port, data)
        client_sock.close()
    except Exception as e:
        logger.error(f"FTP handler error: {e}")


def telnet_handler(client_sock, client_ip, client_port, honeypot):
    try:
        client_sock.send(b"Welcome to Telnet Server\r\nLogin: ")
        
        data = b''
        client_sock.settimeout(5.0)
        try:
            data = client_sock.recv(1024)
        except:
            pass
        
        honeypot.log_connection('telnet', client_ip, client_port, data)
        client_sock.close()
    except Exception as e:
        logger.error(f"Telnet handler error: {e}")


def mysql_handler(client_sock, client_ip, client_port, honeypot):
    try:
        # mysql handshake - not 100% accurate but good enough
        handshake = b'\x0a' + b'5.7.20' + b'\x00' + b'\x00' * 18
        client_sock.send(handshake)
        
        data = b''
        client_sock.settimeout(5.0)
        try:
            data = client_sock.recv(1024)
        except:
            pass
        
        honeypot.log_connection('mysql', client_ip, client_port, data)
        client_sock.close()
    except Exception as e:
        logger.error(f"MySQL handler error: {e}")


def redis_handler(client_sock, client_ip, client_port, honeypot):
    try:
        data = b''
        client_sock.settimeout(5.0)
        try:
            data = client_sock.recv(1024)
        except:
            pass
        
        honeypot.log_connection('redis', client_ip, client_port, data)
        client_sock.close()
    except Exception as e:
        logger.error(f"Redis handler error: {e}")


if __name__ == '__main__':
    import sys
    import time
    
    # check if admin (needed for ports < 1024 on windows)
    if os.name == 'nt':
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin():
            logger.warning("[!] Not running as administrator. Some ports may require admin privileges.")
    
    server = HoneypotServer()
    
    try:
        threads = server.start()
        # keep main thread running
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n" + "="*70)
        logger.info("Shutting down honeypot...")
        server.running = False
        print("="*70 + "\n")
        sys.exit(0)

