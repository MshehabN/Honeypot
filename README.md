# Simple Honeypot Project

Basic honeypot to catch and log connection attempts. Built this to learn about network security and for my portfolio.

## What it does

Listens on different ports and pretends to be various services (SSH, HTTP, FTP, etc). When someone connects, it logs everything. Also has a web dashboard to see what's happening.

## Setup

1. Install dependencies:
   ```
   pip install -r requirements.txt
   ```

2. Run the honeypot:
   ```
   python honeypot.py
   ```

3. In another terminal, start the dashboard:
   ```
   python dashboard.py
   ```

4. Open http://localhost:5000 in your browser

## Configuration

Edit `config.ini` to change ports or enable/disable services. Default ports are non-standard (2222, 8080, etc) so you don't need admin rights.

## Files

- `honeypot.py` - main server that listens for connections
- `dashboard.py` - flask web server for the dashboard
- `config.ini` - settings
- `templates/dashboard.html` - web UI

## Notes

- Don't run this on a production server without isolating it properly
- Only use it on systems you own or have permission to monitor
- Logs are saved to `honeypot_connections.json`
- The dashboard auto-refreshes every 5 seconds

## TODO

- Add email alerts maybe
- Maybe geolocation for IPs
- Could add more fake services
