--------------------------------------------------------------------------------
New
--------------------------------------------------------------------------------

* genie.trafficgen.otg
    * Added TrexOtg
        * Select the TRex Stateless backend with ``os: otg`` and ``platform: trex``.
        * Translate native OTG flows to STL profiles with port and flow metrics.
        * Support variable packet fields, frame sizes, multiple bursts, and additional packet headers.
        * Resolve IPv4 and IPv6 device-flow next hops with ARP and Neighbor Discovery.
        * Support pause and resume, BPF-filtered capture, and native or Linux-backed port link control.
    * Modified Otg
        * Log bounded start and stop flow tables and capture summaries.
        * Add PCAP and PCAPNG summaries and optional capture slicing on compatible controllers.
