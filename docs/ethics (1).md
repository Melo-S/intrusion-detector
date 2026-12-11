# Ethical Considerations

Melvin Sanare, Kaleb Kebede, Tyler Lighthall, Michael Morris  
CPT S 427 | Washington State University

**Authorization and scope.** We developed an offline intrusion detector for defensive education. Our controlled suspicious traffic was generated on an isolated, host-only VirtualBox network using team-controlled equipment. The detector reads saved captures and does not send packets, probe hosts, capture live traffic, or block connections.

**Avoiding harmful malware.** We did not develop malware or exploit payloads for this project. We used Nmap to generate controlled connection patterns for testing rather than deploying malicious software. The Python detector processes saved packet headers and timestamps and reports rule matches without interacting with the monitored devices.

**Privacy and data minimization.** Our detection rules use packet headers and timestamps rather than application payloads. This limits the information needed for detection. The original captures are tracked in a public repository and may contain additional information. Sanitization and authorization for public distribution have not been confirmed; these remain limitations of the project.

**Responsible interpretation.** We treated alerts as indicators of suspicious behavior rather than proof of an attack. We compared packet counts and alert evidence with Wireshark and adjusted the rate threshold after normal browsing produced a false alert. The detector reports alerts rather than automatically blocking or penalizing users.

**Research integrity.** We evaluated three captures and used the normal capture to calibrate the optional rate rule. We reported the results as scenario checks, not general detection accuracy. We documented the limited dataset, baseline reuse, and the need for independent test captures.

**Professional responsibility.** Our approach reflects the ACM Code of Ethics and Professional Conduct, particularly principles 1.2, 1.3, 1.6, and 2.8 on avoiding harm, honesty, privacy, and authorized access.

Reference: Association for Computing Machinery, "ACM Code of Ethics and Professional Conduct," 2018. https://www.acm.org/code-of-ethics
