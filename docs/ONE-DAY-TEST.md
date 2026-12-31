# One day on real servers

A plan for you to carry out; it has not been carried out for this version. Tests have no byte limit: seconds times
speed is what they use, for example 1 Gbit/s for 5 s in both directions is 1.25 GB per protocol and round, plus the warm-up. The watching itself sends nothing.

| Time | What | Length |
|---|---|---|
| Hour 0 | Quick comparison of all protocols (Connection Tests), 5 s | shown before the start |
| Hour 0 | Full comparison of the best three | shown before the start |
| Hour 0 to 24 | Observation, real users only | 24 h, sends nothing |
| Busiest hour | Speed test, 5 s; load check on both servers | under a minute |
| Hour 23 | Full comparison of the same three again | shown before the start |

Keep the export of the observation and the results of both comparisons. Decide only if both agree.

Next to your existing tunnels, not in place of them. Nothing here starts large transfers by itself.

**Before**
- [ ] Backups or snapshots of both servers exist; you can reach a console without SSH
- [ ] `titan backup /root/before.tar.gz` on the Iran server, copied elsewhere
- [ ] Panel: both servers online, tunnel Connected, accelerator state as wanted (Network Diagnostics)
- [ ] Note versions, kernels, CPU and RAM (Settings and Nodes show them)
- [ ] Note the provider's traffic counters of both servers

**First hour**
- [ ] One rule with a test service: open it from outside, TCP and, if used, UDP
- [ ] Speed test of the tunnel once, with a limit you can afford. It shows warm-up, measured time, and why it ended.
      A few seconds do not prove what the path carries all day
- [ ] Compare with your present tunnel: same hour, same direction, alternating, at least three times each
- [ ] Close and open a browser during a download through the tunnel: `systemctl restart titan-panel`. The download goes on
- [ ] `systemctl restart titan-agent` on the node: the same

**Start the observation**: Bandwidth & Traffic > Start observation > 24 hours, or `titan panel observe start 24`

**During the day**
- [ ] A few real users on one port, then more
- [ ] At the busiest hour: Network Diagnostics > Load check on both servers (read-only)
- [ ] If you can afford it: restart the node once and note how long until Connected (also in the report)
- [ ] After some hours: memory of `titan`, `titan-panel`, `titan-agent` (`systemctl status`) should not keep growing

**After 24 hours**
- [ ] Export CSV and JSON; compare the total with the provider's counters (expect a few percent more there: headers, repeats)
- [ ] Interruptions: when, how long, which side? Logs > Engine at that time
- [ ] Latency and retransmissions at quiet and at busy hours
- [ ] Decide on the accelerator: a day with, a day without, or alternating hours

**Stop and go back if** users lose connections repeatedly, memory keeps growing, or another service on the server suffers:
`titan stop NAME`, `titan accel disable`, or `titan update --rollback`.

**Send with a report**: the JSON export, `titan status NAME`, `titan logs NAME`, `titan kernel`, `titan diagnose` of both
servers. They contain addresses but no secrets.
