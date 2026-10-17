#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
whatsapp_ip_capture.py
======================
PROVA DE CONCEITO ACADEMICA - USO EXCLUSIVO EM LABORATORIO E COM CONSENTIMENTO.

Demonstra como o IP publico real de uma pessoa pode ser descoberto durante uma
ligacao 1:1 do WhatsApp. Ligacoes individuais do WhatsApp usam conexao P2P
(peer-to-peer): o audio/video trafega DIRETO entre os dois aparelhos, o que
expoe o IP publico do outro lado.

Fluxo:
  1. Localiza o Wireshark/tshark instalado.
  2. Detecta se o Wireshark ja esta aberto; se nao, oferece abrir.
  3. Lista as interfaces de rede e escolhe a que esta em uso.
  4. Pergunta: "Capturar IP real agora? (Y/n)".
  5. Pede para voce iniciar a ligacao no WhatsApp.
  6. Captura o trafego UDP via tshark em tempo real.
  7. Descarta IPs privados e da Meta/WhatsApp e isola o IP P2P real.
  8. Consulta geolocalizacao em ip-api.com e devolve um JSON com
     IP, porta, horario exato e dados de localizacao.

Requisitos:
  - Windows 11
  - Wireshark instalado (inclui o tshark e o Npcap)
  - WhatsApp Desktop instalado e vinculado a conta
  - Executar como Administrador (necessario para capturar pacotes)
  - Python 3.8+  (nao precisa de nenhum pacote extra do pip)

Uso:
  python whatsapp_ip_capture.py
  python whatsapp_ip_capture.py --seconds 120 --min-packets 80
  python whatsapp_ip_capture.py --interface 2
"""

import argparse
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import datetime

from meta_ranges import is_meta_ip, hostname_is_meta

# --------------------------------------------------------------------------
# Configuracoes padrao
# --------------------------------------------------------------------------
DEFAULT_MAX_SECONDS = 90      # tempo maximo de captura
DEFAULT_MIN_PACKETS = 60      # pacotes para confirmar um IP como o fluxo P2P
IPAPI_URL = (
    "http://ip-api.com/json/{ip}"
    "?fields=status,message,continent,continentCode,country,countryCode,"
    "region,regionName,city,district,zip,lat,lon,timezone,offset,currency,"
    "isp,org,as,asname,mobile,proxy,hosting,query"
)

WIRESHARK_DIRS = [
    r"C:\Program Files\Wireshark",
    r"C:\Program Files (x86)\Wireshark",
]

# Protocolos que sao TUNEL de VPN (nao sao a pessoa!). Se aparecerem, o pacote
# e do seu proprio tunel indo para o servidor da VPN (Mullvad, etc.), e nao da
# chamada P2P do WhatsApp. Ignoramos para nao capturar o IP da VPN por engano.
VPN_TUNNEL_PROTOCOLS = {"wireguard", "openvpn", "esp", "isakmp", "ipsec", "gre"}


# --------------------------------------------------------------------------
# Utilidades de terminal
# --------------------------------------------------------------------------
def c(txt, color):
    cores = {
        "verde": "\033[92m", "vermelho": "\033[91m", "amarelo": "\033[93m",
        "azul": "\033[94m", "ciano": "\033[96m", "negrito": "\033[1m",
        "cinza": "\033[90m",
    }
    return f"{cores.get(color, '')}{txt}\033[0m"


def banner():
    print(c("=" * 66, "azul"))
    print(c("  CallIPWhats - Captura de IP real via ligacao do WhatsApp", "negrito"))
    print(c("  Prova de conceito academica - USO EM LABORATORIO", "cinza"))
    print(c("=" * 66, "azul"))
    print(c(
        "  AVISO: use somente em ambiente controlado e com o consentimento\n"
        "  da pessoa do outro lado. Capturar dados de terceiros sem\n"
        "  autorizacao pode ser crime.", "amarelo"))
    print(c("=" * 66, "azul"))
    print()


# --------------------------------------------------------------------------
# Localizacao do tshark / Wireshark
# --------------------------------------------------------------------------
def find_exe(name):
    """Procura um executavel no PATH e nas pastas padrao do Wireshark."""
    found = shutil.which(name)
    if found:
        return found
    for base in WIRESHARK_DIRS:
        cand = os.path.join(base, name if name.endswith(".exe") else name + ".exe")
        if os.path.exists(cand):
            return cand
    return None


def is_wireshark_running():
    try:
        out = subprocess.run(
            ["tasklist"], capture_output=True, text=True, timeout=10
        ).stdout.lower()
        return "wireshark.exe" in out
    except Exception:
        return False


def maybe_open_wireshark():
    """Detecta o Wireshark; se nao estiver aberto, oferece abri-lo (visual)."""
    if is_wireshark_running():
        print(c("[OK] Wireshark ja esta aberto.", "verde"))
        return
    print(c("[i] Wireshark nao esta aberto.", "amarelo"))
    resp = input("    Deseja abrir o Wireshark agora? (Y/n): ").strip().lower()
    if resp in ("", "y", "s", "yes", "sim"):
        gui = find_exe("Wireshark.exe")
        if not gui:
            print(c("    Nao encontrei o Wireshark.exe (a captura usa o tshark "
                    "mesmo assim).", "cinza"))
            return
        try:
            subprocess.Popen([gui])
            print(c("[OK] Wireshark aberto. A captura em si e feita pelo tshark.",
                    "verde"))
            time.sleep(1.5)
        except Exception as e:
            print(c(f"    Nao consegui abrir o Wireshark: {e}", "cinza"))


# --------------------------------------------------------------------------
# Interfaces de rede
# --------------------------------------------------------------------------
def get_local_ips():
    """Descobre os IPs locais desta maquina (para saber qual lado e o remoto)."""
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ips.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ips.add(info[4][0])
    except Exception:
        pass
    return ips


def list_interfaces(tshark):
    """Executa 'tshark -D' e devolve a lista de interfaces."""
    out = subprocess.run([tshark, "-D"], capture_output=True, text=True).stdout
    ifaces = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        # formato: "1. \Device\NPF_{...} (Ethernet)"
        num, _, rest = line.partition(".")
        rest = rest.strip()
        ifaces.append((num.strip(), rest))
    return ifaces


def choose_interface(tshark, forced):
    ifaces = list_interfaces(tshark)
    if not ifaces:
        print(c("[ERRO] Nenhuma interface encontrada. O Npcap esta instalado? "
                "Esta rodando como Administrador?", "vermelho"))
        sys.exit(1)

    local_ips = get_local_ips()
    print(c("\nInterfaces de rede disponiveis:", "negrito"))
    for num, desc in ifaces:
        print(f"  {c(num, 'ciano')}. {desc}")
    if local_ips:
        print(c(f"\n  (Dica: seu IP local nesta maquina e {', '.join(sorted(local_ips))} "
                "- escolha a interface Wi-Fi/Ethernet que voce esta usando)", "cinza"))

    if forced:
        return forced

    valid = {num for num, _ in ifaces}
    while True:
        escolha = input("\nDigite o numero da interface para capturar: ").strip()
        if escolha in valid:
            return escolha
        print(c("  Numero invalido, tente de novo.", "vermelho"))


# --------------------------------------------------------------------------
# Classificacao de IPs
# --------------------------------------------------------------------------
def is_routable_public(ip_str):
    """True se for um IP publico (nao privado, nao reservado) e nao da Meta."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified):
        return False
    if is_meta_ip(ip):
        return False
    return True


def pick_remote(src, dst, local_ips):
    """Dado src/dst de um pacote, decide qual e o lado REMOTO (a pessoa)."""
    if src in local_ips and dst not in local_ips:
        return dst, "dst"
    if dst in local_ips and src not in local_ips:
        return src, "src"
    # fallback: o lado publico e o remoto; o lado privado e voce
    try:
        s_priv = ipaddress.ip_address(src).is_private
        d_priv = ipaddress.ip_address(dst).is_private
    except ValueError:
        return None, None
    if s_priv and not d_priv:
        return dst, "dst"
    if d_priv and not s_priv:
        return src, "src"
    return None, None


def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


# --------------------------------------------------------------------------
# Captura e analise em tempo real
# --------------------------------------------------------------------------
def capture(tshark, iface, max_seconds, min_packets):
    """
    Captura UDP ao vivo, agrega por IP remoto e devolve o candidato P2P.
    """
    local_ips = get_local_ips()
    cmd = [
        tshark, "-i", iface,
        "-f", "udp",                       # so trafego UDP (audio/video da chamada)
        "-l", "-n",                        # line-buffered, sem resolver nomes (rapido)
        "-T", "fields",
        "-e", "frame.time_epoch",
        "-e", "ip.src", "-e", "ip.dst",
        "-e", "udp.srcport", "-e", "udp.dstport",
        "-e", "_ws.col.Protocol",
        "-E", "separator=|",
    ]

    print(c("\n>> Iniciando captura...", "verde"))
    print(c(">> AGORA: faca a ligacao de VOZ pelo WhatsApp para a pessoa alvo.", "negrito"))
    print(c("   (deixe tocar/atender por alguns segundos)\n", "cinza"))

    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, bufsize=1,
        )
    except Exception as e:
        print(c(f"[ERRO] Falha ao iniciar o tshark: {e}", "vermelho"))
        sys.exit(1)

    # Timer que encerra a captura no tempo maximo.
    threading.Timer(max_seconds, proc.terminate).start()

    stats = {}          # ip -> dados agregados
    excluded = set()    # IPs ja descartados (Meta via DNS reverso)
    start = time.time()
    confirmed = None

    def touch(ip, remote_port, epoch, proto):
        s = stats.get(ip)
        if s is None:
            s = {"packets": 0, "ports": set(), "protos": set(),
                 "first_epoch": epoch, "last_epoch": epoch}
            stats[ip] = s
        s["packets"] += 1
        if remote_port:
            s["ports"].add(remote_port)
        if proto:
            s["protos"].add(proto)
        s["last_epoch"] = epoch
        return s

    try:
        for line in proc.stdout:
            parts = line.rstrip("\n").split("|")
            if len(parts) < 6:
                continue
            epoch, src, dst, sport, dport, proto = parts[:6]
            if not src or not dst:
                continue

            # Descarta trafego de tunel de VPN: e o SEU IP saindo pela VPN,
            # nao o IP da pessoa. (Ex.: WireGuard do Mullvad.)
            if proto and proto.strip().lower() in VPN_TUNNEL_PROTOCOLS:
                continue

            remote, side = pick_remote(src, dst, local_ips)
            if not remote or remote in excluded:
                continue
            if not is_routable_public(remote):
                continue

            remote_port = dport if side == "dst" else sport
            try:
                ep = float(epoch)
            except ValueError:
                ep = time.time()

            s = touch(remote, remote_port, ep, proto)

            # status ao vivo
            top = max(stats.items(), key=lambda kv: kv[1]["packets"])
            sys.stdout.write(
                c(f"\r   monitorando... candidato: {top[0]:<16} "
                  f"pacotes: {top[1]['packets']:<5}", "ciano"))
            sys.stdout.flush()

            if s["packets"] >= min_packets:
                # Confirma, mas antes checa o DNS reverso (pode ser relay da Meta).
                host = reverse_dns(remote)
                if hostname_is_meta(host):
                    excluded.add(remote)
                    stats.pop(remote, None)
                    print(c(f"\n   [descartado] {remote} -> infra da Meta "
                            f"({host}). Continuando...", "cinza"))
                    continue
                confirmed = remote
                break

            if time.time() - start > max_seconds:
                break
    except Exception:
        pass
    finally:
        try:
            proc.terminate()
        except Exception:
            pass

    print()  # quebra a linha do status ao vivo

    # Se nao houve confirmacao imediata, pega o candidato com mais pacotes.
    if not confirmed and stats:
        best_ip, best = max(stats.items(), key=lambda kv: kv[1]["packets"])
        if best["packets"] >= max(10, min_packets // 4):
            host = reverse_dns(best_ip)
            if not hostname_is_meta(host):
                confirmed = best_ip

    if not confirmed:
        return None

    s = stats[confirmed]
    host = reverse_dns(confirmed)
    return {
        "ip": confirmed,
        "hostname": host,
        "ports": sorted(s["ports"], key=lambda p: int(p) if p.isdigit() else 0),
        "packets": s["packets"],
        "protocols": sorted(s["protos"]),
        "interface": iface,
        "first_seen": datetime.fromtimestamp(s["first_epoch"]).astimezone().isoformat(),
        "last_seen": datetime.fromtimestamp(s["last_epoch"]).astimezone().isoformat(),
        "captured_at": datetime.now().astimezone().isoformat(),
    }


# --------------------------------------------------------------------------
# Geolocalizacao (ip-api.com)
# --------------------------------------------------------------------------
def geolocate(ip):
    url = IPAPI_URL.format(ip=ip)
    try:
        with urllib.request.urlopen(url, timeout=15) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception as e:
        return {"status": "fail", "message": f"erro ao consultar ip-api: {e}",
                "query": ip}


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(
        description="Captura o IP real de uma pessoa via ligacao do WhatsApp (lab).")
    parser.add_argument("--seconds", type=int, default=DEFAULT_MAX_SECONDS,
                        help=f"tempo maximo de captura (padrao {DEFAULT_MAX_SECONDS}s)")
    parser.add_argument("--min-packets", type=int, default=DEFAULT_MIN_PACKETS,
                        help=f"pacotes para confirmar o IP (padrao {DEFAULT_MIN_PACKETS})")
    parser.add_argument("--interface", type=str, default=None,
                        help="numero da interface (pula a pergunta)")
    args = parser.parse_args()

    # UTF-8 no terminal do Windows
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

    banner()

    tshark = find_exe("tshark.exe")
    if not tshark:
        print(c("[ERRO] tshark nao encontrado. Instale o Wireshark "
                "(https://www.wireshark.org/download.html) e marque a opcao "
                "de instalar o Npcap.", "vermelho"))
        sys.exit(1)
    print(c(f"[OK] tshark encontrado: {tshark}", "verde"))

    maybe_open_wireshark()

    iface = choose_interface(tshark, args.interface)

    resp = input(c("\n>> Capturar IP real agora? (Y/n): ", "negrito")).strip().lower()
    if resp not in ("", "y", "s", "yes", "sim"):
        print(c("Cancelado pelo usuario.", "amarelo"))
        return

    cap = capture(tshark, iface, args.seconds, args.min_packets)

    if not cap:
        print(c("\n[X] Nenhum IP P2P real foi capturado.", "vermelho"))
        print(c(
            "    Possiveis motivos:\n"
            "    - A chamada nao chegou a ser P2P (caiu em relay/TURN da Meta,\n"
            "      comum quando o NAT e muito restritivo). Tente redes diferentes.\n"
            "    - A ligacao nao foi iniciada durante a janela de captura.\n"
            "    - Interface de rede errada. Rode de novo e escolha a interface\n"
            "      correta (Wi-Fi/Ethernet em uso).\n"
            "    - tshark sem permissao. Rode o terminal como Administrador.", "cinza"))
        return

    print(c(f"\n[+] IP REAL CAPTURADO: {cap['ip']}", "verde"))
    print(c(f"    Porta(s): {', '.join(cap['ports']) or 'n/d'}", "verde"))
    print(c(f"    Horario:  {cap['first_seen']}", "verde"))
    print(c(f"    Pacotes:  {cap['packets']}  |  Protocolos: {', '.join(cap['protocols'])}",
            "cinza"))
    if cap["hostname"]:
        print(c(f"    DNS reverso: {cap['hostname']}", "cinza"))

    print(c("\n>> Consultando geolocalizacao em ip-api.com...", "azul"))
    geo = geolocate(cap["ip"])

    # Veredito automatico: parece pessoa real ou infraestrutura (VPN/servidor)?
    is_infra = bool(geo.get("proxy") or geo.get("hosting"))
    if geo.get("status") == "success" and not is_infra:
        selo = "PROVAVEL PESSOA REAL"
        extra = " (movel/celular)" if geo.get("mobile") else ""
        print(c(f"\n[VEREDITO] {selo}{extra}: {geo.get('country')} / "
                f"{geo.get('regionName')} - {geo.get('isp')}", "verde"))
    elif geo.get("status") == "success":
        print(c(f"\n[VEREDITO] PROVAVEL INFRAESTRUTURA (VPN/proxy/datacenter): "
                f"{geo.get('country')} - {geo.get('isp')}", "vermelho"))

    if geo.get("proxy") or geo.get("hosting"):
        print(c(
            "\n[!] ATENCAO: este IP esta marcado como VPN/proxy/datacenter "
            "(proxy/hosting = true).\n"
            "    Provavelmente NAO e o IP real de uma pessoa, e sim de uma VPN\n"
            "    ou servidor. Se VOCE esta com VPN ligada, DESLIGUE e capture na\n"
            "    interface fisica (Wi-Fi/Ethernet). Se a pessoa alvo estiver com\n"
            "    VPN, o IP real dela nao sera exposto.", "amarelo"))

    resultado = {"capture": cap, "geolocation": geo}

    print(c("\n===================== RESULTADO (JSON) =====================", "negrito"))
    print(json.dumps(geo, indent=4, ensure_ascii=False))
    print(c("------------------- Dados da captura ----------------------", "cinza"))
    print(json.dumps(cap, indent=4, ensure_ascii=False))

    # Salva em arquivo
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_ip = cap["ip"].replace(":", "_")
    fname = f"resultado_{safe_ip}_{ts}.json"
    try:
        with open(fname, "w", encoding="utf-8") as f:
            json.dump(resultado, f, indent=4, ensure_ascii=False)
        print(c(f"\n[OK] Resultado salvo em: {fname}", "verde"))
    except Exception as e:
        print(c(f"[!] Nao consegui salvar o arquivo: {e}", "amarelo"))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(c("\nInterrompido.", "amarelo"))
