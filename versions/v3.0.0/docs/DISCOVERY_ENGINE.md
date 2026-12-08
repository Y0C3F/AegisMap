# Discovery Engine

NetMapper combines **Nmap** (TCP connect/service/OS XML output) and **Scapy** (Layer-2 ARP sweeps where OS privileges permit) into a unified, scope-gated discovery pipeline:

- **Basic**: `-sn` host liveness + ARP
- **Standard**: `-sT --top-ports 100`
- **Service**: `-sT -sV --top-ports 1000`
- **Detailed**: `-sT -sV -O --osscan-guess --top-ports 1000` (+ optional UDP)
- **Custom**: Validated custom port ranges and timing (`T2`-`T4`)
