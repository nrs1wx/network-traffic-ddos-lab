# Offline triage checklist: possible SYN or UDP flood-like pattern

This checklist is for reviewing an authorized offline PCAP or synthetic flow file. It does not authorize changes to a live network and is not a production response plan.

## 1. Possible SYN-flood-like pattern

1. Confirm the alert's UTC window, destination, SYN count, total TCP packets, and configured threshold.
2. Inspect the relevant capture slice and check whether packets are initial SYNs (SYN set, ACK clear), not SYN-ACK replies.
3. Compare the count and window rate with nearby windows and expected traffic for the destination.
4. Look for corroborating evidence in connection-state or service logs if those records are available. This lab does not track completed handshakes.
5. Mark the result as benign, suspicious, or inconclusive only after reviewing context; record a false positive only when ground truth supports that label.

## 2. Possible UDP-flood-like pattern

1. Confirm the alert's UTC window, destination, UDP packet/byte totals, and the threshold that was crossed.
2. Review destination ports and compare packet and byte rates with nearby windows and expected service traffic.
3. If DNS or another UDP service is involved, compare the records with authorized service logs and known workload before interpreting the burst.
4. Look for corroborating evidence in other authorized records. The lab does not inspect application payloads or identify reflection/amplification behavior.
5. Mark the result as benign, suspicious, or inconclusive only after reviewing context; record a false positive only when ground truth supports that label.

For either pattern, preserve the source file and report, note the threshold configuration, and escalate uncertainty to the system owner. The project performs no blocking, filtering, or other response action.
