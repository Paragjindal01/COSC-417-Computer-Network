#!/usr/bin/env python3
"""
lab2.py - COSC 417 Lab 2
"""
import subprocess, re, time, os, sys

try:
    from ipwhois.asn import IPASN
    from ipwhois.net import Net
except ImportError:
    print("ipwhois is not installed. Run: pip3 install ipwhois")
    sys.exit(1)


def run_traceroute(ip, timeout=60):
    # macOS: numeric output, 1 probe per hop, max 30 hops
    cmd = ["traceroute", "-n", "-q", "1", "-m", "30", ip]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.stdout
    except FileNotFoundError:
        print("traceroute not found. Install (brew install traceroute) and re-run.")
        return ""
    except subprocess.TimeoutExpired:
        print(f"Traceroute to {ip} timed out.")
        return ""
    except Exception as e:
        print(f"Error running traceroute to {ip}: {e}")
        return ""

def extract_ips(tr_output):
    # Find IPv4 addresses
    ips = re.findall(r'(\d{1,3}(?:\.\d{1,3}){3})', tr_output)
    # Remove the first match if it is duplicate target entry
    if len(ips) > 1:
        return ips[1:]
    return ips

def lookup_asn(ip):
    try:
        net = Net(ip)
        obj = IPASN(net)
        res = obj.lookup()
        return (res.get('asn'),
                res.get('asn_description'),
                res.get('prefix'),
                res.get('asn_country_code'))
    except Exception:
        return (None, "Non-lookupable IP address", None, None)

def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    iplist_path = os.path.join(script_dir, "iplist.txt")
    output_path = os.path.join(script_dir, "asnoutput.txt")

    if not os.path.exists(iplist_path):
        print("iplist.txt not found in folder. Create it and re-run.")
        sys.exit(1)

    with open(iplist_path, "r") as f:
        targets = [l.strip() for l in f if l.strip() and not l.strip().startswith("#")]

    with open(output_path, "w") as out:
        out.write("COSC 417 Lab 2 - ASN lookup output\n\n")
        for target in targets:
            out.write("="*72 + "\n")
            out.write(f"Target: {target}\n")
            print(f"[*] Running traceroute to {target} ...")
            tr = run_traceroute(target)
            if not tr:
                out.write("Traceroute failed or no output.\n\n")
                continue
            hops = extract_ips(tr)
            out.write(f"Hops found: {len(hops)}\n")
            for hop in hops:
                asn, desc, prefix, country = lookup_asn(hop)
                out_line = f"{hop} | ASN: {asn} | {desc} | prefix: {prefix} | country: {country}\n"
                out.write(out_line)
                print("    " + out_line.strip())
                time.sleep(0.4)
            out.write("\n")
    print(f"[+] Done. Output written to {output_path}")

if __name__ == "__main__":
    main()


