"""Runs inside the server's container, for the tests with real clients:

    docker exec -i ipsec-ui python3 -P - file pc windows < helper.py        what the panel offers for download
    docker exec -i ipsec-ui python3 -P - set mode=full dns= < helper.py     change settings
"""
import sys

from ipsecui.rpc import Client
from ipsecui.web import clientfiles

agent = Client("/run/ipsec-ui/agent.sock")
command, *rest = sys.argv[1:]
if command == "set":
    agent.call("settings.update", **dict(pair.split("=", 1) for pair in rest))
else:
    device = agent.call("device.get", name=rest[0])
    make = {"windows": clientfiles.windows_script, "android": clientfiles.android_profile}[rest[1]]
    sys.stdout.buffer.write(make(device, device["info"], agent.call("ca")))
