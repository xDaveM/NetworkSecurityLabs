
set -euo pipefail

PCAP="${1:?pcap required}"
BSSID="${2:-}"

if [[ "${HASHCAT:-0}" == "1" ]]; then
  hcxpcapngtool -o hash.hc22000 "$PCAP"
  hashcat -m 22000 hash.hc22000 -a 3 'Acme?d?d?d?d?d?d'
  hashcat -m 22000 hash.hc22000 --show
else
  if [[ -z "$BSSID" ]]; then
    echo "BSSID required (find it with: aircrack-ng $PCAP)" >&2
    exit 1
  fi
  if [[ ! -f wordlist.txt ]]; then
    seq -w 0 999999 | sed 's/^/Acme/' > wordlist.txt
  fi
  aircrack-ng -w wordlist.txt -e "Acme-WiFi" -b "$BSSID" "$PCAP"
fi