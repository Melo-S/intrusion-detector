# Ethical Considerations

Michael Morris | CPT S 427 | Washington State University

**Authorization and scope.** Our project is intended for defensive education using saved network captures. We should analyze only networks and datasets for which we have permission. The controlled suspicious scenarios took place on an isolated VirtualBox network according to our team notes. Our detector does not capture live traffic, probe hosts or block packets. Any future traffic generation should remain within an authorized test environment.

**Privacy and data minimization.** Packet captures may contain IP addresses, DNS requests, device identifiers and sensitive content. Our rules use packet headers and timestamps rather than application payloads, but the original captures may contain more information than we need. Because the captures are publicly available, we should confirm permission to publish them and check for sensitive data. If necessary, we should coordinate sanitization and removal of sensitive files from the project history. We would also redact identifying information in screenshots and limit access to raw captures.

**Responsible interpretation.** We consider an alert an indication of suspicious behavior, not proof of an attack. Normal browsing and TCP retransmissions can produce false alerts, while attacks outside our rules may go undetected. We should verify alerts against packet evidence before taking action. Our detector is not intended to automatically block or penalize users.

**Research integrity.** Our evaluation uses only three captures, and the normal capture is also used to calculate the optional rate threshold. We would report these limitations rather than present the results as general detection accuracy. We should preserve genuine evidence, credit each member’s work and test independent authorized datasets in future evaluations.

**Professional responsibility.** These considerations align with the ACM Code of Ethics and Professional Conduct, particularly principles 1.2, 1.3, 1.6 and 2.8, which concern harm, honesty, privacy and authorization. Our goal is to keep the project useful for learning and defensive analysis while respecting the privacy and rights of others.

Reference: Baldwin Wallace University ACM/ACM-W, “Code of Ethics,” summary of the ACM Code of Ethics and Professional Conduct (2018). [Online]. Available: https://bw.acm.org/code-of-ethics. Accessed Nov. 30, 2026.
