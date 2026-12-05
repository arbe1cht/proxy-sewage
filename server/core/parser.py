SAMPLE_URI = "vless://550e8400-e29b-41d4-a716-446655440000@185.10.20.30:443?security=reality&sni=https://google.com&fp=chrome&pbk=abc123&sid=01&type=tcp&flow=xtls-rprx-vision#Zurich-Clean"
from dataclasses import dataclass
from urllib.parse import urlparse, parse_qs, unquote
import json 
import ipaddress

# proxy_link = input("Enter VLESS link: ")

@dataclass
class Vless:
    name : str | None
    uuid : str
    host : str
    port : int
    security : str | None
    sni : str | None
    fp : str | None
    pbk : str | None
    sid : str | None
    type : str | None
    flow : str | None
    address_type : str | None
    # is_alive : bool | None

def vless_parser(proxy_link: str):
    processing_proxy = proxy_link.strip()
    if not processing_proxy.startswith("vless://"):
        raise ValueError("Invalid VLESS link")
    comment_start = processing_proxy.find("#")
    if comment_start != -1 and comment_start < len(processing_proxy) - 1:
        vless_name = unquote(processing_proxy[comment_start+1:]).strip()
        if not vless_name:
            vless_name = None
        processing_proxy = processing_proxy[:comment_start]
    else:
        vless_name = None
        
    core_part, sep, query_params = processing_proxy.partition("?")
    raw_params: dict[str, str | None] = {}
    if query_params:
        query_params = query_params.split("&")
        for item in query_params:
            if not item:
                continue
            key, sep, val = item.partition("=")
            if sep == "":
                raw_params[key] = None
            else:
                raw_params[key] = unquote(val)
    if core_part.startswith("vless://"):
        core_part = core_part[len("vless://"):]
    uuid, sep, address = core_part.partition("@")
    if uuid == "":
        raise ValueError("Invalid VLESS link: missing UUID")

    if not sep or not address: # checking if the link has a host and port
        raise ValueError("Invalid VLESS link: missing host and port")

    if address.startswith("["): # checking is address is packed in brackets (IPv6)
        address = address.removeprefix("[") # removing brackets if they are present
        host, sep, port = address.partition("]:") # delimiting host and port
    else:
        host, sep, port = address.partition(":") # delimiting host and port
    if not sep: 
        raise ValueError("Invalid VLESS link: missing port") # host and port delimiter is missing
    

    try: # checking if the port is integer
        port = int(port)   
    except ValueError:
        raise ValueError("Invalid VLESS link: port must be integer")

    if port < 1 or port > 65535: # port diapason check
            raise ValueError("Invalid VLESS link: port must be between 1 and 65535")

    try:
        if not host: # checking if the host is empty
            raise ValueError("Invalid VLESS link: host is empty")
        ipaddress.IPv4Address(host) # checking if the host is a valid IP address
        address_type = "ipv4"
    except ipaddress.AddressValueError:
        try:
            ipaddress.IPv6Address(host) # checking if the host is a valid IPv6 address
            address_type = "ipv6"
        except ipaddress.AddressValueError:
            address_type = "domain" # domain type even if not valid address cuz it difficult and unnecessary to check
    return Vless(
        name=vless_name,
        uuid=uuid,
        host=host,
        port=port,
        security=raw_params.get("security"),
        sni=raw_params.get("sni"),
        fp=raw_params.get("fp"),
        pbk=raw_params.get("pbk"),
        sid=raw_params.get("sid"),
        type=raw_params.get("type"),
        flow=raw_params.get("flow"),
        address_type=address_type)

cases = [
    (True, "vless://550e8400-e29b-41d4-a716-446655440000@185.10.20.30:443#ok"),
    (True, "vless://550e8400-e29b-41d4-a716-446655440000@[2001:db8::1]:443#v6"),
    (True, "vless://550e8400-e29b-41d4-a716-446655440000@sub.example.com:8443"),
    (False, "vless://550e8400-e29b-41d4-a716-446655440000@185.10.20.30:99999"),
    (False, "vless://550e8400-e29b-41d4-a716-446655440000@185.10.20.30:abc"),
]

for should_pass, uri in cases:
    try:
        out = vless_parser(uri)
        assert should_pass, f"Expected error, got {out}"
        print("PASS:", uri, "->", out.address_type, out.port)
    except Exception as exc:
        assert not should_pass, f"Unexpected error on {uri}: {exc}"
        print("FAIL (expected):", uri, "->", type(exc).__name__, exc)