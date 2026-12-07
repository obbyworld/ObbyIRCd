import base64
import json
import ssl
import urllib.request

import pytest

from lib.container import IrcdContainer

RPC_PASSWORD = "rpcpw1234"


@pytest.fixture
def rpc_ircd(request):
    # The container publishes 8080, so we serve RPC there and move websockets aside.
    env = {"RPC_PASSWORD": RPC_PASSWORD, "RPC_PORT": "8080", "WS_PORT": "8081", **request.param}
    container = IrcdContainer(env=env).up()
    try:
        container.wait_ready()
        yield container
    finally:
        container.down()


def rpc_info(port):
    request = urllib.request.Request(
        f"https://127.0.0.1:{port}/api",
        data=json.dumps({"jsonrpc": "2.0", "method": "rpc.info", "params": {}, "id": 1}).encode(),
        headers={"Authorization": "Basic " + base64.b64encode(f"admin:{RPC_PASSWORD}".encode()).decode()},
    )
    with urllib.request.urlopen(request, timeout=10, context=ssl._create_unverified_context()) as response:
        return json.load(response)["result"]


@pytest.mark.parametrize("rpc_ircd", [{}, {"RPC_ALLOWED_IPS": "*"}], indirect=True, ids=["default", "any"])
def test_rpc_answers_an_allowed_address(rpc_ircd):
    assert "rpc.info" in rpc_info(rpc_ircd.host_port(8080))["methods"]


@pytest.mark.parametrize("rpc_ircd", [{"RPC_ALLOWED_IPS": "203.0.113.7 2001:db8::/32"}], indirect=True, ids=["other"])
def test_rpc_refuses_other_addresses(rpc_ircd):
    with pytest.raises(OSError):
        rpc_info(rpc_ircd.host_port(8080))
