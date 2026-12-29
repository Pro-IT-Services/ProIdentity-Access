#!/usr/bin/env python3
"""A stand-in for GitHub: standin.py FOLDER CERTIFICATE

FOLDER/base has the releases (v<version>/ and the file latest), as tools/testrelease
makes them. Every address that somebody asks for goes into FOLDER/log. If there is a
file FOLDER/fault, addresses that end with its text get the answer 503.
"""
import http.server
import json
import os
import re
import shutil
import ssl
import sys

folder, certificate = sys.argv[1:]
base = os.path.join(folder, 'base')
RELEASES = '/Pro-IT-Services/ProIdentity-Access/releases'


def latest():
    with open(os.path.join(base, 'latest')) as f:
        return f.read().strip()


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        host = self.headers.get('Host', '')
        with open(os.path.join(folder, 'log'), 'a') as f:
            f.write(host + self.path + '\n')
        fault = os.path.join(folder, 'fault')
        if os.path.exists(fault):
            with open(fault) as f:
                if self.path.endswith(f.read().strip()):
                    self.send_error(503)
                    return
        if host == 'api.github.com' and self.path == '/repos' + RELEASES + '/latest':
            body = json.dumps({'tag_name': 'v' + latest()}).encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        path = self.path.replace(RELEASES + '/latest/download/', RELEASES + '/download/v' + latest() + '/')
        m = re.fullmatch(re.escape(RELEASES) + r'/download/(v[0-9.]+/[A-Za-z0-9._-]+)', path)
        file = os.path.join(base, m.group(1)) if m else ''
        if host != 'github.com' or not os.path.isfile(file):
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Length', str(os.path.getsize(file)))
        self.end_headers()
        with open(file, 'rb') as f:
            shutil.copyfileobj(f, self.wfile)

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(('127.0.0.1', 443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(certificate)
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
