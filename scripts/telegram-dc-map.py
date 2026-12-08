"""Print the IPv4 general lane from Telegram's public help.getConfig response."""
import asyncio
import collections
import ipaddress
import logging
import time

from telethon.tl.alltlobjects import LAYER
from telethon import functions
from telethon.network import ConnectionTcpAbridged, MTProtoSender


async def fetch(address, dc):
    logs = collections.defaultdict(lambda: logging.getLogger("telegram"))
    sender = MTProtoSender(None, loggers=logs, retries=1, auto_reconnect=False)
    try:
        await sender.connect(ConnectionTcpAbridged(address, 443, dc, loggers=logs))
        query = functions.InitConnectionRequest(
            api_id=4, device_model="D2K", system_version="1", app_version="1",
            system_lang_code="en", lang_pack="", lang_code="en",
            query=functions.help.GetConfigRequest(),
        )
        return await sender.send(functions.InvokeWithLayerRequest(LAYER, query))
    finally:
        await sender.disconnect()


async def main():
    for address, dc in [("149.154.167.50", 2), ("149.154.167.91", 4)]:
        try:
            config = await asyncio.wait_for(fetch(address, dc), 25)
            break
        except Exception:
            if dc == 4:
                raise

    groups = collections.defaultdict(lambda: collections.defaultdict(set))
    for endpoint in config.dc_options:
        ip = ipaddress.ip_address(endpoint.ip_address)
        if ip.version == 4 and (endpoint.port == 443 or not endpoint.this_port_only):
            groups[ip][endpoint.port == 443].add(
                (endpoint.id, bool(endpoint.media_only or endpoint.cdn))
            )
    expires = int(config.expires.timestamp())
    if not groups or expires <= time.time():
        raise ValueError("empty or expired Telegram configuration")
    print(expires)
    for ip, ports in sorted(groups.items()):
        roles = ports.get(True, ports.get(False))
        if len(roles) == 1 and not next(iter(roles))[1]:
            print(ip)
    fallback = ipaddress.ip_address("149.154.167.50")
    if fallback not in groups:
        print(fallback)


if __name__ == "__main__":
    asyncio.run(main())
