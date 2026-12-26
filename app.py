"""The Threat-TLS web page. Starting it also starts the monitor; see core.py for the options."""
import logging
import threading
from datetime import timezone

from flask import Flask, jsonify, render_template

from attacks import stop_tools_on_exit
from core import argument_parser, watch
from db import SessionLocal
from models import Server

app = Flask(__name__)


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/server/<ip>:<int:port>')
def server_details(ip, port):
    return render_template('server_details.html', server=f'{ip}:{port}')


@app.route('/charts/<server_key>')
def charts_page(server_key):
    return render_template('charts.html', server_key=server_key)


@app.route('/api/server_statuses')
def api_server_statuses():
    with SessionLocal() as session:
        return jsonify({f'{server.ip}:{server.port}': server.overall_status for server in session.query(Server)})


@app.route('/api/server_details/<ip>:<int:port>')
def api_server_details(ip, port):
    with SessionLocal() as session:
        server = session.query(Server).filter_by(ip=ip, port=port).first()
        if not server:
            return jsonify({}), 404
        return jsonify({
            'overall_status': server.overall_status,
            'attacks': [
                {
                    'attack_name': result.attack_name,
                    'tool': result.tool,
                    'vulnerable': result.vulnerable,
                    'log_content': result.log_content,
                    'timestamp': result.timestamp.replace(tzinfo=timezone.utc).isoformat(),
                }
                for result in server.attacks
            ],
        })


if __name__ == '__main__':
    parser = argument_parser()
    parser.add_argument('--listen', metavar='ADDRESS', default='127.0.0.1',
                        help='address to serve the page on (it has no login, so think before opening it up)')
    parser.add_argument('--port', type=int, default=5000)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(message)s')
    logging.getLogger('werkzeug').setLevel(logging.ERROR)
    stop_tools_on_exit()
    threading.Thread(target=watch, args=(args.ids, args.log, args.json, args.networks), daemon=True).start()
    app.run(args.listen, args.port, threaded=True)
