"""
ics_signatures.py
------------------
Reference database of known Industrial Control System (ICS) / OT
protocol ports and Shodan/Censys tags. This is used purely for
CLASSIFICATION of OSINT results (i.e. "this exposed port looks like
a PLC/HMI/historian"), not for interacting with or exploiting any
device. No connection is ever made to a live OT device by this tool.
"""

# port -> (protocol name, typical asset type, risk note)
ICS_OT_PORTS = {
    102:   ("S7comm / S7comm-plus / IEC 61850 MMS", "Siemens PLC or IEC 61850 substation IED",
            "Often unauthenticated; engineering access exposure."),
    502:   ("Modbus/TCP", "PLC / RTU / generic industrial device",
            "Modbus has no built-in authentication or encryption."),
    503:   ("Modbus/TCP (alt)", "PLC / RTU", "See 502."),
    20000: ("DNP3", "Substation RTU / SCADA master (utilities)",
            "Legacy protocol, weak/no auth in many deployments."),
    2404:  ("IEC 60870-5-104", "Substation automation / SCADA (utilities, Europe)",
            "Common in power grid telecontrol; often unauthenticated."),
    44818: ("EtherNet/IP (CIP)", "Rockwell/Allen-Bradley PLC",
            "Widely used in North American manufacturing."),
    1911:  ("Niagara Fox", "Tridium Niagara building automation (BAS)",
            "Frequently exposed BMS/BAS controllers."),
    4911:  ("Niagara Fox (TLS)", "Tridium Niagara BAS", "See 1911."),
    47808: ("BACnet/IP", "Building automation controller (HVAC, access control)",
            "Common in smart-building / facilities OT."),
    789:   ("Red Lion Crimson", "Red Lion HMI/RTU", "Legacy HMI exposure."),
    9600:  ("OMRON FINS", "OMRON PLC", "Industrial automation."),
    5006:  ("GE SRTP", "GE Fanuc PLC", "Industrial automation."),
    18245: ("GE-SRTP alt", "GE PLC", "Industrial automation."),
    1962:  ("PCWorx", "Phoenix Contact PLC", "Industrial automation."),
    5094:  ("HART-IP", "Process instrumentation gateway", "Process industry."),
    9410:  ("Kepware / OPC", "OPC server / historian gateway",
            "Bridges IT/OT; high-value pivot point if exposed."),
    4840:  ("OPC UA", "OPC UA server (modern SCADA/historian)",
            "Check for anonymous auth allowed."),
    34962: ("PROFINET DCP", "PROFINET device (Siemens/general automation)",
            "Discovery/config protocol; exposure suggests flat network reachable from internet."),
    34963: ("PROFINET DCP (alt)", "PROFINET device", "See 34962."),
    34964: ("PROFINET DCP (alt)", "PROFINET device", "See 34962."),
    2455:  ("CoDeSys", "CoDeSys-based PLC (multi-vendor)",
            "Widely used PLC runtime; historically weak/no auth in older versions."),
    1200:  ("CoDeSys (alt)", "CoDeSys-based PLC", "See 2455."),
    1502:  ("TriStation", "Triconex Safety Instrumented System (SIS)",
            "Safety-critical controller; internet exposure is severe (linked to TRITON/TRISIS malware family)."),
    4000:  ("Foxboro/Foxbolt DCS", "Schneider Electric Foxboro DCS",
            "Process control system component."),
    4800:  ("Moxa NPort", "Moxa serial-to-Ethernet gateway",
            "Common OT/serial bridge; often bridges legacy serial devices onto IP with weak auth."),
    18000: ("iFIX / GE Proficy", "GE Proficy iFIX HMI/SCADA",
            "SCADA HMI package; exposure indicates operator-facing system reachable externally."),
    47100: ("Beckhoff ADS", "Beckhoff TwinCAT PLC",
            "Automation Device Specification protocol; historically no authentication."),
    48898: ("Beckhoff ADS (alt)", "Beckhoff TwinCAT PLC", "See 47100."),
}

# Shodan search tags / product strings useful for OT/ICS discovery.
# These are passive queries against Shodan's existing internet-wide scan
# index -- this tool never scans the target itself.
SHODAN_ICS_QUERY_TEMPLATES = [
    'port:502 "{domain}"',
    'port:102 "{domain}"',
    'port:20000 "{domain}"',
    'port:2404 "{domain}"',
    'port:44818 "{domain}"',
    'port:47808 "{domain}"',
    'port:1911 "{domain}"',
    'port:4840 "{domain}"',
    'port:2455 "{domain}"',
    'port:47100 "{domain}"',
    'tag:ics hostname:"{domain}"',
    'tag:scada hostname:"{domain}"',
    'product:"Siemens" hostname:"{domain}"',
    'product:"Schneider" hostname:"{domain}"',
    'product:"Rockwell" hostname:"{domain}"',
    'product:"Beckhoff" hostname:"{domain}"',
]

# General IT exposure queries (web, remote access, databases, etc.)
SHODAN_IT_QUERY_TEMPLATES = [
    'hostname:"{domain}"',
    'ssl:"{domain}"',
    'http.title:"{domain}"',
]


def classify_port(port: int):
    """Return classification tuple for a given port, or None if not a known ICS/OT port."""
    return ICS_OT_PORTS.get(port)


def is_ot_asset(open_ports):
    """Given an iterable of open ports for a host, return True if any match a known OT/ICS port."""
    return any(p in ICS_OT_PORTS for p in open_ports)
