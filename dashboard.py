#!/usr/bin/env python3
# web dashboard for viewing honeypot logs

from flask import Flask, render_template, jsonify
import json
import os
from collections import Counter

app = Flask(__name__)

LOG_FILE = 'honeypot_connections.json'


def load_logs():
    # load connection logs from json file
    if os.path.exists(LOG_FILE):
        try:
            with open(LOG_FILE, 'r') as f:
                return json.load(f)
        except:
            return []
    return []


@app.route('/')
def index():
    return render_template('dashboard.html')


@app.route('/api/logs')
def get_logs():
    # return all logs as json
    logs = load_logs()
    return jsonify(logs)


@app.route('/api/stats')
def get_stats():
    # calculate stats from logs
    logs = load_logs()
    
    if not logs:
        return jsonify({
            'total_connections': 0,
            'unique_ips': 0,
            'services': {},
            'top_ips': [],
            'recent_connections': []
        })
    
    # count by service type
    services = Counter(log['service'] for log in logs)
    
    # unique IP count
    unique_ips = len(set(log['client_ip'] for log in logs))
    
    # top IPs
    ip_counts = Counter(log['client_ip'] for log in logs)
    top_ips = [{'ip': ip, 'count': count} for ip, count in ip_counts.most_common(10)]
    
    # recent connections
    recent = sorted(logs, key=lambda x: x['timestamp'], reverse=True)[:20]
    
    return jsonify({
        'total_connections': len(logs),
        'unique_ips': unique_ips,
        'services': dict(services),
        'top_ips': top_ips,
        'recent_connections': recent
    })


if __name__ == '__main__':
    # make sure templates dir exists
    os.makedirs('templates', exist_ok=True)
    
    print("Starting Honeypot Dashboard on http://localhost:5000")
    app.run(host='0.0.0.0', port=5000, debug=False)

