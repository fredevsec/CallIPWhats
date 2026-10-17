"""
meta_ranges.py
----------------
Faixas de IP (CIDR) pertencentes a Meta / Facebook / WhatsApp (ASN AS32934).

Qualquer IP que caia dentro destas faixas NAO e o IP real da pessoa: e um
servidor de sinalizacao, STUN/TURN ou relay da propria Meta. O objetivo do
projeto e justamente DESCARTAR estes IPs e ficar apenas com o IP P2P real.

Estas faixas mudam de tempos em tempos. A Meta publica os blocos oficiais via:
    whois -h whois.radb.net -- '-i origin AS32934'
    ou consultando https://bgp.he.net/AS32934

Se durante a apresentacao algum IP da Meta "vazar" como se fosse o real,
basta adicionar o CIDR correspondente aqui.
"""

import ipaddress

# --- IPv4 (AS32934 - Facebook/Meta) ---------------------------------------
META_CIDRS_V4 = [
    "31.13.24.0/21",
    "31.13.64.0/18",
    "45.64.40.0/22",
    "57.144.0.0/14",
    "66.220.144.0/20",
    "69.63.176.0/20",
    "69.171.224.0/19",
    "74.119.76.0/22",
    "102.132.96.0/20",
    "103.4.96.0/22",
    "129.134.0.0/16",
    "157.240.0.0/16",
    "173.252.64.0/18",
    "179.60.192.0/22",
    "185.60.216.0/22",
    "185.89.216.0/22",
    "204.15.20.0/22",
]

# --- IPv6 (AS32934) --------------------------------------------------------
META_CIDRS_V6 = [
    "2a03:2880::/32",
    "2401:db00::/32",
    "2620:0:1c00::/40",
]

# Precompila os objetos de rede para consulta rapida.
_META_NETWORKS = [ipaddress.ip_network(c) for c in (META_CIDRS_V4 + META_CIDRS_V6)]

# Palavras que, se aparecerem no DNS reverso do IP, indicam infraestrutura
# da Meta (mesmo que o CIDR ainda nao esteja na lista acima).
META_HOSTNAME_HINTS = (
    "facebook",
    "fbcdn",
    "fbsv",
    "tfbnw",
    "whatsapp",
    "instagram",
    "meta.com",
)


def is_meta_ip(ip):
    """Retorna True se o IP (str ou objeto) pertencer a uma faixa da Meta."""
    if isinstance(ip, str):
        try:
            ip = ipaddress.ip_address(ip)
        except ValueError:
            return False
    for net in _META_NETWORKS:
        if ip.version == net.version and ip in net:
            return True
    return False


def hostname_is_meta(hostname):
    """Retorna True se o hostname (DNS reverso) parecer da Meta."""
    if not hostname:
        return False
    h = hostname.lower()
    return any(hint in h for hint in META_HOSTNAME_HINTS)
