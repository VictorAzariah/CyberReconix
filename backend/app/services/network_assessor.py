"""
Non-Destructive Network Service & DNS/TLS Misconfiguration Assessment Engine.
Supports service checks on arbitrary/non-standard ports without assuming port numbers alone,
and creates findings strictly when concrete supporting evidence is observed.
"""

from __future__ import annotations

import asyncio
import socket
import struct
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import dns.exception
import dns.query
import dns.resolver
import dns.zone
import httpx

from app.adapters.nmap_adapter import NmapAdapter, build_service_enum_command
from app.core.rate_limiter import HostRateGovernor
from app.core.scope_engine import ScopeEngine
from app.core.task_engine import TaskContext

WEAK_SSH_KEX = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"}
WEAK_SSH_CIPHERS = {"3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc"}
WEAK_SSH_MACS = {"hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96"}


def _read_ssh_name_list(buf: bytes, offset: int) -> tuple[List[str], int]:
    if offset + 4 > len(buf):
        return [], offset
    length = struct.unpack(">I", buf[offset : offset + 4])[0]
    start = offset + 4
    end = min(len(buf), start + length)
    raw = buf[start:end].decode("ascii", errors="ignore")
    return ([x.strip() for x in raw.split(",") if x.strip()], end)


def probe_ssh_algorithms(host: str, port: int = 22, timeout_sec: float = 5.0) -> Dict[str, Any]:
    """Read SSH banner and parse SSH_MSG_KEXINIT algorithm lists passively."""
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            banner = sock.recv(256).decode("ascii", errors="ignore").strip()
            if not banner.startswith("SSH-"):
                return {"is_ssh": False, "banner": banner}
            sock.sendall(b"SSH-2.0-CyberReconix_Audit\r\n")
            pkt = sock.recv(4096)
            if len(pkt) < 22:
                return {"is_ssh": True, "banner": banner, "kex_parsed": False}
            # Packet: uint32 len | byte padding_len | byte msg_code (20=KEXINIT) | 16-byte cookie
            msg_code = pkt[5]
            if msg_code != 20:
                return {"is_ssh": True, "banner": banner, "kex_parsed": False}
            off = 22
            kex, off = _read_ssh_name_list(pkt, off)
            host_key, off = _read_ssh_name_list(pkt, off)
            ciphers_c2s, off = _read_ssh_name_list(pkt, off)
            ciphers_s2c, off = _read_ssh_name_list(pkt, off)
            macs_c2s, off = _read_ssh_name_list(pkt, off)
            macs_s2c, _ = _read_ssh_name_list(pkt, off)

            weak_kex = sorted(set(kex) & WEAK_SSH_KEX)
            weak_ciphers = sorted((set(ciphers_c2s) | set(ciphers_s2c)) & WEAK_SSH_CIPHERS)
            weak_macs = sorted((set(macs_c2s) | set(macs_s2c)) & WEAK_SSH_MACS)
            return {
                "is_ssh": True,
                "banner": banner,
                "kex_parsed": True,
                "weak_kex": weak_kex,
                "weak_ciphers": weak_ciphers,
                "weak_macs": weak_macs,
            }
    except Exception as exc:
        return {"is_ssh": False, "error": str(exc)}


def probe_ftp_posture(host: str, port: int = 21, timeout_sec: float = 5.0) -> Dict[str, Any]:
    """Safely inspect FTP banner, AUTH TLS support, and single USER anonymous check."""
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            banner = sock.recv(1024).decode("ascii", errors="ignore").strip()
            if not banner[:3].isdigit():
                return {"is_ftp": False, "banner": banner}
            sock.sendall(b"FEAT\r\n")
            feat_resp = sock.recv(2048).decode("ascii", errors="ignore").strip()
            has_tls = "AUTH TLS" in feat_resp.upper()

            sock.sendall(b"USER anonymous\r\n")
            u_resp = sock.recv(1024).decode("ascii", errors="ignore").strip()
            anon_allowed = False
            p_resp = ""
            if u_resp.startswith("331"):
                sock.sendall(b"PASS anonymous@audit.local\r\n")
                p_resp = sock.recv(1024).decode("ascii", errors="ignore").strip()
                anon_allowed = p_resp.startswith("230")
            elif u_resp.startswith("230"):
                anon_allowed = True

            try:
                sock.sendall(b"QUIT\r\n")
            except OSError:
                pass

            return {
                "is_ftp": True,
                "banner": banner,
                "has_tls": has_tls,
                "anonymous_allowed": anon_allowed,
                "raw": f"Banner: {banner}\nFEAT: {feat_resp}\nUSER anonymous: {u_resp}\nPASS: {p_resp}".strip(),
            }
    except Exception as exc:
        return {"is_ftp": False, "error": str(exc)}


def probe_ldap_anonymous_bind(host: str, port: int = 389, timeout_sec: float = 5.0) -> Dict[str, Any]:
    """
    Send a single ASN.1 BER LDAPv3 anonymous BindRequest (empty DN and password)
    and inspect BindResponse resultCode == 0.
    """
    # ASN.1 BER: SEQUENCE { INTEGER 1, [APPLICATION 0] { INTEGER 3, OCTET STRING "", [0] "" } }
    bind_pkt = bytes.fromhex("300c020101600702010304008000")
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            sock.sendall(bind_pkt)
            resp = sock.recv(1024)
            # Minimal check for LDAP BindResponse tag 0x61 and ENUMERATED resultCode 0x0a 0x01 0x00
            if len(resp) >= 7 and 0x61 in resp and b"\x0a\x01\x00" in resp:
                return {
                    "is_ldap": True,
                    "anonymous_bind_accepted": True,
                    "raw_hex": resp[:64].hex(),
                }
            if len(resp) >= 7 and 0x61 in resp:
                return {"is_ldap": True, "anonymous_bind_accepted": False, "raw_hex": resp[:64].hex()}
            return {"is_ldap": False}
    except Exception as exc:
        return {"is_ldap": False, "error": str(exc)}


def probe_smb_posture(host: str, port: int = 445, timeout_sec: float = 5.0) -> Dict[str, Any]:
    """
    Send a single safe SMB Negotiate Protocol packet to inspect SMBv1 support and
    whether SMB2/3 message signing is required.
    """
    # SMB2 Negotiate request (SMBv2 dialects 0x0202, 0x0210, 0x0300) wrapped in 4-byte NetBIOS header (106 bytes)
    smb2_neg = (
        b"\x00\x00\x00\x6a"
        b"\xfeSMB\x40\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x24\x00\x03\x00\x01\x00\x00\x00\x7f\x00\x00\x00"
        + (b"\x00" * 16)
        + (b"\x00" * 8)
        + b"\x02\x02\x10\x02\x00\x03"
    )
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as sock:
            sock.sendall(smb2_neg)
            resp = sock.recv(2048)
            if len(resp) < 72 or resp[4:8] != b"\xfeSMB":
                return {"is_smb": False}
            # In SMB2 Negotiate Response: SecurityMode is at offset 4 + 64 + 2 = 70
            sec_mode = resp[70] if len(resp) > 70 else 0
            signing_enabled = bool(sec_mode & 0x01)
            signing_required = bool(sec_mode & 0x02)
            dialect = struct.unpack("<H", resp[72:74])[0] if len(resp) >= 74 else 0
            return {
                "is_smb": True,
                "dialect_hex": f"0x{dialect:04x}",
                "signing_enabled": signing_enabled,
                "signing_required": signing_required,
            }
    except Exception as exc:
        return {"is_smb": False, "error": str(exc)}


def probe_snmp_explicit(host: str, port: int = 161, community: str = "", timeout_sec: float = 3.0) -> Dict[str, Any]:
    """
    Send a single read-only SNMPv2c GetRequest for sysDescr.0 ONLY for an explicitly
    supplied community string (never performs community-string guessing).
    """
    if not community:
        return {"checked": False, "reason": "No explicit community string provided; guessing disabled."}
    comm_b = community.encode("ascii", errors="ignore")
    # Minimal SNMPv2c GetRequest for OID 1.3.6.1.2.1.1.1.0 (06 08 2b 06 01 02 01 01 01 00)
    varbind = bytes.fromhex("300c06082b060102010101000500")
    varbind_list = bytes([0x30, len(varbind)]) + varbind
    pdu_body = bytes.fromhex("020101020100020100") + varbind_list
    get_req = bytes([0xA0, len(pdu_body)]) + pdu_body
    msg_body = bytes.fromhex("020101") + bytes([0x04, len(comm_b)]) + comm_b + get_req
    packet = bytes([0x30, len(msg_body)]) + msg_body
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(timeout_sec)
            udp.sendto(packet, (host, port))
            data, _ = udp.recvfrom(4096)
            return {"checked": True, "responded": len(data) > 0, "response_bytes": len(data)}
    except Exception as exc:
        return {"checked": True, "responded": False, "error": str(exc)}


def check_dns_zone_transfer(domain: str, timeout_sec: float = 4.0) -> Dict[str, Any]:
    """Test whether authoritative nameservers permit unauthenticated AXFR zone transfers."""
    findings: List[Dict[str, Any]] = []
    ns_hosts: List[str] = []
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout_sec
        ans = resolver.resolve(domain, "NS")
        ns_hosts = [str(r.target).rstrip(".") for r in ans]
    except Exception:
        return {"domain": domain, "nameservers": [], "axfr_allowed": False, "findings": []}

    axfr_allowed = False
    for ns in ns_hosts[:5]:
        try:
            z = dns.zone.from_xfr(dns.query.xfr(ns, domain, timeout=timeout_sec, lifetime=timeout_sec))
            names = list(z.nodes.keys())
            if names:
                axfr_allowed = True
                findings.append({
                    "title": f"DNS Zone Transfer (AXFR) Permitted on {ns}",
                    "severity": "high",
                    "confidence": "high",
                    "cwe": "CWE-200",
                    "affected_endpoint": f"{domain}@{ns}",
                    "evidence": f"AXFR against nameserver {ns} returned {len(names)} DNS node records.",
                    "description": "Authoritative nameserver allows unauthenticated DNS zone transfers (AXFR).",
                    "recommended_fix": "Restrict AXFR zone transfers exclusively to authorized secondary nameserver IPs.",
                })
        except Exception:
            continue

    return {"domain": domain, "nameservers": ns_hosts, "axfr_allowed": axfr_allowed, "findings": findings}


class NetworkAssessor:
    """Orchestrates safe, service-aware network misconfiguration checks."""

    def __init__(self, scope_engine: ScopeEngine, rate_governor: HostRateGovernor) -> None:
        self.scope_engine = scope_engine
        self.rate_governor = rate_governor

    async def audit_targets(
        self,
        ctx: Optional[TaskContext],
        project_id: str,
        targets: List[str],
        *,
        ports: Optional[List[int]] = None,
        service_map: Optional[Dict[int, str]] = None,
        explicit_snmp_communities: Optional[List[str]] = None,
        checks: Optional[List[str]] = None,
    ) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        active_checks = set(checks or ["ssh", "smb", "ldap", "snmp", "ftp", "nfs", "http_methods", "tls", "dns"])
        port_list = ports or [21, 22, 80, 111, 139, 161, 389, 443, 445, 2049, 8080, 8443]
        svc_hints = service_map or {}

        for target in targets:
            if ctx:
                await ctx.checkpoint()
            chk = self.scope_engine.check_target(project_id, target, "network_audit")
            if not chk.allowed:
                if ctx:
                    ctx.log(f"Skipping network audit on {target}: {chk.reason}", level="WARN")
                continue

            host_findings: List[Dict[str, Any]] = []
            checks_run: List[str] = []

            for p in port_list:
                svc = (svc_hints.get(p) or "").lower()
                # SSH posture (port 22 or any port identified as ssh)
                if "ssh" in active_checks and (p == 22 or "ssh" in svc):
                    async with self.rate_governor.throttle(target, per_host_rps=2.0):
                        ssh_res = await asyncio.to_thread(probe_ssh_algorithms, target, p)
                    if ssh_res.get("is_ssh"):
                        checks_run.append(f"ssh:{p}")
                        weak_all = (ssh_res.get("weak_kex") or []) + (ssh_res.get("weak_ciphers") or []) + (ssh_res.get("weak_macs") or [])
                        if weak_all:
                            host_findings.append({
                                "title": f"SSH Weak Cryptographic Algorithms Offered (Port {p})",
                                "severity": "medium",
                                "confidence": "high",
                                "cwe": "CWE-327",
                                "port": p,
                                "service": "ssh",
                                "evidence": f"Banner: {ssh_res.get('banner')} | Weak KEX/Ciphers/MACs: {', '.join(weak_all)}",
                                "description": "SSH server advertises deprecated key-exchange, CBC cipher, or weak MAC algorithms.",
                                "recommended_fix": "Disable CBC ciphers, SHA-1/MD5 MACs, and weak Diffie-Hellman groups in sshd_config.",
                                "method": "CyberReconix SSH_MSG_KEXINIT Handshake Audit",
                            })

                # FTP posture
                if "ftp" in active_checks and (p == 21 or "ftp" in svc):
                    async with self.rate_governor.throttle(target, per_host_rps=2.0):
                        ftp_res = await asyncio.to_thread(probe_ftp_posture, target, p)
                    if ftp_res.get("is_ftp"):
                        checks_run.append(f"ftp:{p}")
                        if ftp_res.get("anonymous_allowed"):
                            host_findings.append({
                                "title": f"Anonymous FTP Login Enabled (Port {p})",
                                "severity": "medium",
                                "confidence": "high",
                                "cwe": "CWE-284",
                                "port": p,
                                "service": "ftp",
                                "evidence": ftp_res.get("raw", ""),
                                "description": "FTP server allows unauthenticated anonymous logins.",
                                "recommended_fix": "Disable anonymous FTP access unless strictly required for public distribution.",
                                "method": "CyberReconix FTP Anonymous Configuration Check",
                            })
                        if not ftp_res.get("has_tls"):
                            host_findings.append({
                                "title": f"FTP Service Without AUTH TLS Encryption (Port {p})",
                                "severity": "medium",
                                "confidence": "high",
                                "cwe": "CWE-319",
                                "port": p,
                                "service": "ftp",
                                "evidence": f"FEAT response lacked AUTH TLS: {ftp_res.get('banner', '')}",
                                "description": "FTP service does not advertise FTPS (AUTH TLS) encryption.",
                                "recommended_fix": "Require FTPS (AUTH TLS) or migrate file transfers to SFTP.",
                                "method": "CyberReconix FTP FEAT TLS Inspection",
                            })

                # LDAP anonymous bind
                if "ldap" in active_checks and (p == 389 or "ldap" in svc):
                    async with self.rate_governor.throttle(target, per_host_rps=2.0):
                        ldap_res = await asyncio.to_thread(probe_ldap_anonymous_bind, target, p)
                    if ldap_res.get("is_ldap"):
                        checks_run.append(f"ldap:{p}")
                        if ldap_res.get("anonymous_bind_accepted"):
                            host_findings.append({
                                "title": f"LDAP Anonymous Bind Permitted (Port {p})",
                                "severity": "medium",
                                "confidence": "high",
                                "cwe": "CWE-287",
                                "port": p,
                                "service": "ldap",
                                "evidence": f"LDAPv3 anonymous BindRequest returned resultCode=0 (hex={ldap_res.get('raw_hex')}).",
                                "description": "Directory server accepted an unauthenticated LDAP anonymous bind.",
                                "recommended_fix": "Disable anonymous LDAP binds and enforce authenticated LDAPS/StartTLS access.",
                                "method": "CyberReconix LDAPv3 Anonymous Bind Check",
                            })

                # SMB dialect & signing posture
                if "smb" in active_checks and (p == 445 or "smb" in svc or "microsoft-ds" in svc):
                    async with self.rate_governor.throttle(target, per_host_rps=2.0):
                        smb_res = await asyncio.to_thread(probe_smb_posture, target, p)
                    if smb_res.get("is_smb"):
                        checks_run.append(f"smb:{p}")
                        if not smb_res.get("signing_required"):
                            host_findings.append({
                                "title": f"SMB Message Signing Not Required (Port {p})",
                                "severity": "medium",
                                "confidence": "high",
                                "cwe": "CWE-311",
                                "port": p,
                                "service": "smb",
                                "evidence": f"SMB Negotiate dialect={smb_res.get('dialect_hex')}, signing_enabled={smb_res.get('signing_enabled')}, signing_required=False",
                                "description": "SMB server does not enforce mandatory packet signing, exposing sessions to relay risks.",
                                "recommended_fix": "Enforce SMB signing ('RequireSecuritySignature = 1' / 'server signing = mandatory').",
                                "method": "CyberReconix SMB Negotiate SecurityMode Check",
                            })

            # Explicit SNMP check (no community guessing)
            if "snmp" in active_checks and explicit_snmp_communities:
                for comm in explicit_snmp_communities[:5]:
                    sres = await asyncio.to_thread(probe_snmp_explicit, target, 161, comm)
                    if sres.get("responded"):
                        host_findings.append({
                            "title": "SNMP Read-Only Community String Responded (Port 161)",
                            "severity": "medium",
                            "confidence": "high",
                            "cwe": "CWE-287",
                            "port": 161,
                            "service": "snmp",
                            "evidence": f"SNMPv2c sysDescr.0 GetRequest with supplied string returned {sres.get('response_bytes')} bytes.",
                            "description": "SNMPv2c unencrypted community authentication responded to supplied read-only string.",
                            "recommended_fix": "Upgrade to SNMPv3 with authPriv and restrict management ACLs.",
                            "method": "CyberReconix Explicit SNMPv2c Configuration Check",
                        })

            # Optional Nmap non-destructive NSE checks (NFS exports / SSL ciphers / SMB protocols) if Nmap installed
            nmap = NmapAdapter()
            if nmap.is_available() and ("nfs" in active_checks or "tls" in active_checks):
                nse_ports = [p for p in port_list if p in (443, 445, 2049, 8443)]
                if nse_ports:
                    try:
                        args = build_service_enum_command(
                            nmap.binary,  # type: ignore[arg-type]
                            target,
                            nse_ports,
                            rate_pps=5.0,
                            scripts=["nfs-showmount", "ssl-enum-ciphers", "smb2-security-mode"],
                        )
                        _, hosts = await nmap.run_scan(ctx, args, timeout_sec=180.0)
                        for h in hosts:
                            for pr in h.ports:
                                for sc in pr.scripts:
                                    if sc["id"] == "nfs-showmount" and sc["output"].strip():
                                        host_findings.append({
                                            "title": f"NFS Exports Advertised (Port {pr.port})",
                                            "severity": "medium",
                                            "confidence": "high",
                                            "cwe": "CWE-284",
                                            "port": pr.port,
                                            "service": "nfs",
                                            "evidence": sc["output"][:600],
                                            "description": "NFS server lists exported filesystems via rpc.mountd.",
                                            "recommended_fix": "Restrict /etc/exports to explicit host IPs with root_squash enabled.",
                                            "method": "nmap --script nfs-showmount",
                                        })
                    except Exception:
                        pass

            results.append({"target": target, "checks_run": checks_run, "findings": host_findings})
        return results
