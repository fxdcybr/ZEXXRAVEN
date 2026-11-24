
# ZEXXRAVEN Network Intelligence
# Curated indicators for defensive host-based network monitoring.
# Indicators provide context, not proof of malicious activity.

HIGH_RISK_TOOLS = {
    # Reverse shells, relays and tunnels
    "nc", "ncat", "netcat", "netcat-openbsd", "netcat-traditional",
    "socat", "chisel", "gost", "ligolo-ng", "ligolo",
    "frp", "frpc", "frps", "rathole", "ngrok",
    "localtunnel", "serveo", "cloudflared",
    "iodine", "dnscat2", "dnscat", "ptunnel",
    "stunnel", "autossh", "sshuttle", "proxychains",
    "proxifier", "3proxy", "tinyproxy", "rinetd", "redsocks",

    # C2 and post-exploitation frameworks
    "cobaltstrike", "teamserver", "metasploit", "msfconsole",
    "msfvenom", "meterpreter", "sliver", "sliver-server",
    "brute-ratel", "havoc", "mythic", "empire",
    "powershell-empire", "pupy", "pupysh", "poshc2",
    "merlin", "caldera", "covenant",

    # Remote shell utilities
    "plink",
}

CONTEXTUAL_TOOLS = {
    # Remote access and RMM
    "anydesk", "teamviewer", "teamviewer_service",
    "screenconnect", "connectwise", "connectwisecontrol",
    "splashtop", "rustdesk", "remmina", "realvnc",
    "vncserver", "vncviewer", "tightvnc", "ultravnc",
    "x11vnc", "remotepc", "remoteutilities", "dwservice",
    "atera", "pulseway", "simplehelp", "meshcentral",
    "meshagent", "tacticalrmm", "ninjaone", "ninjarmm",
    "action1", "logmein", "gotoassist", "bomgar",
    "beyondtrust", "zohoassist", "supremo", "parsec",
    "chrome-remote-desktop", "quickassist", "ammyy",
    "ammyyadmin", "nomachine", "nxserver", "guacamole",

    # Remote administration
    "ssh", "sshd", "telnet", "telnetd", "mstsc",
    "winrm", "winrs", "powershell", "pwsh", "wsl",

    # IDE and development tunnels
    "code", "code-tunnel", "vscode", "vscode-server",
    "remote-cli", "jetbrains", "gateway",

    # Web servers, proxies and network infrastructure
    "nginx", "apache2", "httpd", "caddy", "traefik",
    "envoy", "haproxy", "cloudflared", "tailscale",
    "wireguard", "openvpn", "vpnagent", "zerotier-one",
}

SCANNING_TOOLS = {
    # Network discovery and port scanners
    "nmap", "masscan", "zmap", "rustscan", "naabu",
    "netdiscover", "arp-scan", "fping", "ping",
    "hping3", "nping", "unicornscan", "angryip", "ipscan",

    # Web and application scanners
    "nikto", "dirb", "dirbuster", "gobuster",
    "ffuf", "feroxbuster", "wfuzz", "sqlmap",
    "wpscan", "whatweb", "nuclei", "httpx",
    "katana", "amass", "subfinder", "assetfinder",
}

PACKET_ANALYSIS_TOOLS = {
    # Packet capture and analysis
    "tcpdump", "wireshark", "tshark", "dumpcap",
    "netsniff-ng", "termshark", "pktmon", "windump",

    # Traffic manipulation and MITM
    "ettercap", "bettercap", "mitmproxy",
    "burpsuite", "burp", "arpspoof", "dsniff",
    "macof", "responder", "inveigh", "scapy",
    "netresec",
}

MINING_TOOLS = {
    "xmrig", "minerd", "cpuminer", "ccminer",
    "cgminer", "bfgminer", "cryptonight", "ethminer",
    "kawpow", "lolminer", "gminer", "trex",
    "phoenixminer", "nbminer", "teamredminer",
    "nanominer",
}

# Ports are contextual indicators only.
# A port match alone must not be treated as proof of compromise.
SUSPICIOUS_REMOTE_PORTS = {
    2222: "Alternate SSH or custom remote service",
    2323: "Alternate Telnet",
    4444: "Common alternate shell or C2 port",
    4443: "Alternate HTTPS or tunnel",
    5555: "Alternate remote service or debugging",
    6666: "IRC or alternate control service",
    6667: "IRC",
    6697: "IRC over TLS",
    9001: "Alternate service or Tor-related use",
    9002: "Alternate service",
    12345: "Legacy remote-control association",
    12346: "Legacy alternate remote-control port",
    1337: "Common custom service port",
    31337: "Historically associated with backdoors",
    54321: "Custom high-port service",
    8081: "Alternate HTTP or proxy",
    8888: "Alternate HTTP or proxy",
    9999: "Alternate application service",
    10000: "Administration or alternate service",
    20000: "Custom application service",
    44444: "Custom high-port service",
}

COMMON_SERVICE_PORTS = {
    20: "FTP Data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP Server",
    68: "DHCP Client", 69: "TFTP", 80: "HTTP",
    88: "Kerberos", 110: "POP3", 111: "RPCbind",
    119: "NNTP", 123: "NTP", 135: "Microsoft RPC",
    137: "NetBIOS Name", 138: "NetBIOS Datagram",
    139: "NetBIOS Session", 143: "IMAP", 161: "SNMP",
    162: "SNMP Trap", 179: "BGP", 389: "LDAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS",
    500: "IKE / IPsec", 514: "Syslog", 515: "LPD Printing",
    587: "SMTP Submission", 631: "IPP Printing",
    636: "LDAPS", 853: "DNS over TLS", 993: "IMAPS",
    995: "POP3S", 1080: "SOCKS Proxy", 1194: "OpenVPN",
    1433: "Microsoft SQL Server", 1521: "Oracle Database",
    1701: "L2TP", 1723: "PPTP", 1883: "MQTT",
    1900: "SSDP", 2049: "NFS", 2083: "Secure Web Administration",
    2087: "Secure Web Administration", 2181: "ZooKeeper",
    2375: "Docker API", 2376: "Secure Docker API",
    3000: "Development Web Service", 3306: "MySQL / MariaDB",
    3389: "RDP", 3690: "Subversion", 4443: "Alternate HTTPS",
    5000: "Development / Application Service",
    5001: "Development / Application Service",
    5060: "SIP", 5061: "SIP TLS", 5353: "Multicast DNS",
    5355: "LLMNR", 5432: "PostgreSQL", 5601: "Kibana",
    5900: "VNC", 5901: "VNC Alternate", 5985: "WinRM HTTP",
    5986: "WinRM HTTPS", 6379: "Redis", 6443: "Kubernetes API",
    6667: "IRC", 7001: "Application Server",
    8000: "Development HTTP", 8008: "HTTP Alternate",
    8080: "HTTP Alternate", 8081: "HTTP Alternate",
    8088: "HTTP Alternate", 8443: "HTTPS Alternate",
    8888: "HTTP Alternate", 9000: "Application Service",
    9001: "Application Service", 9090: "Application / Admin Service",
    9200: "Elasticsearch HTTP", 9300: "Elasticsearch Transport",
    9418: "Git Protocol", 10000: "Webmin / Administration",
    11211: "Memcached", 27017: "MongoDB",
}

COMMON_LISTENER_PORTS = {
    21, 22, 25, 53, 67, 69, 80, 88, 110, 111, 123,
    135, 139, 143, 161, 162, 179, 389, 443, 445,
    465, 500, 514, 515, 587, 631, 636, 853, 993,
    995, 1080, 1194, 1433, 1521, 1701, 1723, 1883,
    1900, 2049, 2083, 2087, 2181, 2375, 2376, 3000,
    3306, 3389, 3690, 5000, 5001, 5060, 5061, 5353,
    5355, 5432, 5601, 5900, 5901, 5985, 5986, 6379,
    6443, 6667, 7001, 8000, 8008, 8080, 8081, 8088,
    8443, 8888, 9000, 9001, 9090, 9200, 9300, 9418,
    10000, 11211, 27017,
}

# Only locations with a meaningful execution-risk context are included.
# Common user directories such as Downloads and Desktop are intentionally excluded.
SUSPICIOUS_PATH_PATTERNS = {
    "linux": (
        "/tmp/",
        "/var/tmp/",
        "/dev/shm/",
        "/run/user/",
    ),
    "windows": (
        "\\temp\\",
        "\\appdata\\local\\temp\\",
        "\\users\\public\\",
        "\\$recycle.bin\\",
    ),
}

KNOWN_SERVICE_PROCESS_MAP = {
    22: {"ssh", "sshd"},
    53: {"dns", "named", "bind", "dnsmasq", "systemd-resolved"},
    80: {"nginx", "apache2", "httpd", "caddy", "iis", "w3wp"},
    443: {"nginx", "apache2", "httpd", "caddy", "iis", "w3wp"},
    445: {"smbd", "system", "services"},
    3306: {"mysqld", "mariadbd"},
    3389: {"svchost", "termsrv"},
    5432: {"postgres", "postgresql"},
    5900: {"vncserver", "x11vnc", "winvnc"},
    6379: {"redis-server"},
    8080: {"java", "node", "python", "python3", "nginx"},
    8443: {"java", "node", "python", "python3", "nginx"},
    27017: {"mongod"},
}
