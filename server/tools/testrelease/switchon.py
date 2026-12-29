#!/usr/bin/env python3
"""What the first admin does in the panel: switchon.py ADDRESS SETTINGS SECRET-FILE

Signs in at https://ADDRESS with the password from the settings, switches 2FA on, whose secret goes into SECRET-FILE, and switches
remote management on. It asks for nothing that the page wouldn't show, and ends with an error if something is missing there.
"""
import base64
import hashlib
import hmac
import json
import re
import ssl
import struct
import sys
import time
import urllib.request

address, settings, secret_file = sys.argv[1:]
base = f'https://{address}'
password = re.search(r'^WG_ADMIN_PASS=(\S+)', open(settings).read(), re.M).group(1)


def call(method, path, body=None, token=None):
    headers = {'Content-Type': 'application/json', 'Origin': base}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(base + '/api/v1' + path, method=method, data=data, headers=headers)
    # The server has made its certificate itself. The test compares its code elsewhere.
    with urllib.request.urlopen(r, context=ssl._create_unverified_context(), timeout=20) as f:
        text = f.read()
        return json.loads(text) if text else None


def code(secret):
    mac = hmac.new(base64.b32decode(secret + '=' * (-len(secret) % 8)), struct.pack('>Q', int(time.time() // 30)), hashlib.sha1).digest()
    at = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[at:at + 4])[0] & 0x7fffffff) % 10**6:06d}"


token = call('POST', '/auth/login', {'username': 'admin', 'password': password})['token']
secret = call('POST', '/auth/totp/setup', {'password': password}, token)['secret']
with open(secret_file, 'w') as f:
    f.write(secret)
call('POST', '/auth/totp/confirm', {'code': code(secret), 'password': password}, token)
time.sleep(31 - time.time() % 30)  # each code counts once
token = call('POST', '/auth/login', {'username': 'admin', 'password': password, 'totp_code': code(secret)})['token']
page = call('GET', '/remote/switch', None, token)
missing = [n for n in page['needs'] if not n['ok']]
if missing:
    sys.exit(f'missing: {missing}')
call('POST', '/remote/switch/on', {'addresses': page['found'][:1], 'port': page['port']}, token)
print('on, at', page['found'])
