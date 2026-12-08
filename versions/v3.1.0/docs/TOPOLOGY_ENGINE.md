# Topology Engine

NetMapper builds a `networkx.Graph` from discovered devices and classifies every edge into one of three evidence categories:

1. **Observed (`observed`)**: Directly observed traceroute hops or L2 ARP adjacency.
2. **Inferred (`inferred`)**: Logical subnet-to-gateway association when a Router/Firewall/Switch is present.
3. **Unknown (`unknown`)**: Unverified shared-subnet peer link when no gateway is identified.

Physical switch-port wiring is never fabricated from subnet membership alone.
