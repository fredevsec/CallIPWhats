# CallIPWhats Captura do IP real via ligação do WhatsApp

<img width="1774" height="887" alt="zaap" src="https://github.com/user-attachments/assets/55df329b-2f0e-4ac6-8c75-234e6a6cb219" />

---

## Por que isso funciona?

As **ligações individuais (1:1) do WhatsApp são P2P (peer-to-peer)**. Para reduzir
latência, o áudio/vídeo trafega **diretamente entre os dois aparelhos**, em vez de
passar por um servidor central. Consequência: durante a ligação, o seu aparelho
"conversa" direto com o IP público do outro lado e esse tráfego aparece na sua
placa de rede.

O script captura esse tráfego UDP com o **tshark** (o motor de linha de comando do
Wireshark), descarta:

- IPs privados / da sua própria máquina (`192.168.x.x`, `10.x`, etc.);
- IPs da **Meta / Facebook / WhatsApp** (servidores STUN/TURN, sinalização e relay);
- Não utilize VPNs, Baixe o WhatsApp Desktop

e isola o **IP P2P real** — aquele com um fluxo intenso e sustentado de pacotes UDP.

### Limitação importante (documentar na apresentação)

Se o WhatsApp **não** conseguir estabelecer o P2P (NAT muito restritivo, CGNAT,
firewall), a chamada cai em um **servidor relay/TURN da própria Meta**. Nesse caso
só aparece o IP da Meta e o IP real **não** é exposto e o script vai informar
isso. Em laboratório, com **você numa rede (PC) e a outra pessoa em outra rede
(celular no 4G/5G ou outro Wi-Fi)**, o P2P quase sempre é estabelecido.

---

## Requisitos

| Item | Observação |
|------|------------|
| Windows 11 | testado no ambiente do projeto |
| Wireshark | https://www.wireshark.org/download.html — **marque instalar o Npcap** |
| WhatsApp Desktop | instalado e vinculado à conta |
| Python 3.8+ | `python --version` — **não precisa de `pip install`** (só biblioteca padrão) |
| Administrador | a captura de pacotes exige privilégios elevados |

O `tshark.exe` vem junto com o Wireshark (normalmente em
`C:\Program Files\Wireshark\`). O script o localiza automaticamente.

---

## Como usar

1. Abra o **WhatsApp Desktop** e confirme que está logado.
2. Dê um duplo-clique em **`run.bat`** (ele pede elevação de Administrador
   automaticamente).
   - Ou, num terminal **como Administrador**:
     ```bat
     python whatsapp_ip_capture.py
     ```
3. O script vai:
   - localizar o tshark;
   - detectar / oferecer abrir o Wireshark;
   - listar as interfaces de rede (escolha a Wi-Fi/Ethernet em uso — ele mostra
     o seu IP local como dica);
   - perguntar **`Capturar IP real agora? (Y/n)`** → responda **Y**.
4. **Faça a ligação de voz pelo WhatsApp** para a pessoa alvo e deixe tocar/atender
   por alguns segundos.
5. Quando o fluxo P2P for identificado, o script devolve o **JSON** com o IP,
   porta, horário exato e a geolocalização (via [ip-api.com](https://ip-api.com)),
   e salva um arquivo `resultado_<ip>_<data>.json`.

### Parâmetros opcionais

```bat
python whatsapp_ip_capture.py --seconds 120     # tempo maximo de captura
python whatsapp_ip_capture.py --min-packets 80  # pacotes para confirmar o IP
python whatsapp_ip_capture.py --interface 2     # pula a escolha de interface
```

---

## Exemplo de saída

```json
{
    "status": "success",
    "country": "Brazil",
    "regionName": "São Paulo",
    "city": "São Paulo",
    "lat": -23.5475,
    "lon": -46.6361,
    "isp": "Claro NXT Telecomunicacoes Ltda",
    "mobile": false,
    "proxy": false,
    "query": "189.33.48.4"
}
```

Junto vão os dados da captura:

```json
{
    "ip": "189.33.48.4",
    "ports": ["3478", "49172"],
    "packets": 63,
    "protocols": ["UDP"],
    "first_seen": "2026-08-10T20:15:42.317-03:00",
    "captured_at": "2026-08-10T20:15:47.902-03:00"
}
```

---

## Arquivos do projeto

| Arquivo | Função |
|---------|--------|
| `whatsapp_ip_capture.py` | script principal (captura + análise + geolocalização) |
| `meta_ranges.py` | faixas de IP da Meta/WhatsApp a serem descartadas |
| `run.bat` | atalho que executa o script como Administrador |
| `README.md` | este arquivo |

---

## Solução de problemas

- **"tshark não encontrado"** → instale o Wireshark e marque o Npcap.
- **"Nenhuma interface encontrada"** → rode como Administrador; confirme o Npcap.
- **Só aparece IP da Meta / nenhum IP real** → a chamada não virou P2P. Coloque os
  dois lados em **redes diferentes** (ex.: celular no 4G/5G). É a limitação
  esperada do TURN/relay — vale citar na apresentação.
- **Interface errada** → rode de novo e escolha a interface cujo IP local bate com
  a rede que você está usando.
- **Faixa da Meta "vazando" como real** → adicione o CIDR em `meta_ranges.py`.

---

## Como explicar na apresentação (resumo)

1. Ligação 1:1 do WhatsApp = P2P → tráfego direto entre os dois IPs.
2. Wireshark/tshark captura o UDP da chamada.
3. Filtramos ruído (IP local) e infraestrutura da Meta.
4. Sobra o IP público real do outro lado → geolocalizamos com ip-api.com.
5. Mitigação: usar VPN, ou depender do relay (grupos, ou NAT restritivo) esconde
   o IP. Chamadas em **grupo** já passam por servidor e **não** expõem o IP P2P.

   Prova de conceito **acadêmica** que demonstra como o IP público real de uma
pessoa pode ser descoberto durante uma **ligação 1:1 do WhatsApp**.

> ⚠️ **Uso exclusivo em laboratório e com consentimento.** Este projeto é
> educacional (disciplina de segurança/redes). Capturar dados de terceiros sem
> autorização é ilegal. Use apenas entre aparelhos/contas de teste da própria
> equipe.
