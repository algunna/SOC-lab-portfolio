# Windows Network Connectivity Incident

Date: December 5, 2026

Status: Connectivity restored; post-reboot verification pending.

## Executive summary
A personal Windows workstation experienced an internet connectivity failure. Investigation identified VPN-related persistent Windows Filtering Platform entries. Connectivity subsequently returned. VPN filtering is the leading hypothesis, not a conclusively proven root cause.

## Investigation
| Diagnostic | Observation |
| --- | --- |
| Windows Firewall policy | Public profile enabled; outbound traffic allowed by default |
| Outbound rule query | No matching enabled blocking rules in queried store |
| TCP connectivity | Direct IP TCP port 443 test failed |
| Ethernet bindings | IPv4 and IPv6 enabled |
| Service inspection | NordVPN, updater and threat protection services identified |
| Service isolation | Services stopped; connectivity initially still failed |
| WFP state inspection | Persistent VPN kill-switch and split-tunnel entries observed |
| Recovery | Direct IP and hostname pings subsequently succeeded |

Diagnostic commands included `Test-NetConnection 1.1.1.1 -Port 443`, `Get-NetAdapterBinding -Name Ethernet`, `Get-Service *Nord*`, and `netsh wfp show state`.

## Recovery validation
| Metric | Result |
| --- | --- |
| Standalone ping | 100/100 received, 0% loss |
| Average latency | 11 ms |
| Minimum / maximum latency | 5 / 32 ms |
| Download | 308.61 Mbps |
| Upload | 333.91 Mbps |
| Loaded download latency | 94 ms |
| Loaded upload latency | 27 ms |

An earlier concurrent speed and ping test produced a 144 ms maximum and 35 ms average, consistent with queueing under load. No cable fault was demonstrated.

## Limitations and closure
The exact recovery trigger, VPN uninstall completion and individual blocking filter were not independently verified. WFP names alone do not prove packet-drop attribution. This was a personal availability incident, not a confirmed cyberattack. Confirm connectivity after reboot and verify intended endpoint protections remain active before closing the case.

## Skills demonstrated
PowerShell, endpoint diagnostics, TCP/IP troubleshooting, firewall analysis, evidence-based investigation and recovery validation.

## Evidence handling
Results transcribed from operator-provided screenshots and test descriptions. Raw screenshots and system dumps excluded to protect personal network and device identifiers.
