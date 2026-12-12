rule MAL_Lnx_Kworkerd_Guard_Nov26 {
  meta:
    description = "Detects the downloaded Kworkerd Linux ELF guard executable via its ARMADA control marker and guard state, diagnostic, or event strings"
    category    = "malware"
    author      = "w33t"
    reference   = "kworkerd Linux botnet analysis, YARA section"
    date        = "2026-11-27"

  strings:
    $control     = "ARMADA_GUARD_CTL"
    $guard_pid   = "ARMADA_GUARD_PID"
    $guard_event = "/guard/event"
    $guard_error = "guard: missing --payload/--key"

  condition:
    filesize < 4MB and
    uint32be(0) == 0x7F454C46 and uint16(4) == 0x0102 and
    (uint16(16) == 2 or uint16(16) == 3) and
    $control and 2 of ($guard_*)
}

rule MAL_Lnx_Kworkerd_Agent_Nov26 {
  meta:
    description = "Detects the decoded Kworkerd Linux ELF agent executable via the Hydra Tor bundle marker, an ARMADA miner configuration marker, and a bot protocol string"
    category    = "malware"
    author      = "w33t"
    reference   = "kworkerd Linux botnet analysis, YARA section"
    date        = "2026-11-27"

  strings:
    $tor_bundle         = "HYDRATORBLOB0001"
    $miner_config       = "ARMADA_MINER_CFG"
    $protocol_challenge = "AUTH_CHALLENGE:"
    $protocol_relay     = "RELAY_AUTH:"

  condition:
    filesize < 32MB and
    uint32be(0) == 0x7F454C46 and uint16(4) == 0x0102 and
    (uint16(16) == 2 or uint16(16) == 3) and
    $tor_bundle and $miner_config and any of ($protocol_*)
}

rule MAL_Lnx_Kworkerd_Preload_Nov26 {
  meta:
    description = "Detects the extracted Kworkerd Linux ELF preload shared library via its three concealment settings and a network or diagnostic filtering marker"
    category    = "malware"
    author      = "w33t"
    reference   = "kworkerd Linux botnet analysis, YARA section"
    date        = "2026-11-27"

  strings:
    $setting_pid       = "RK_PID"
    $setting_ports     = "RK_PORTS"
    $setting_files     = "RK_FILES"
    $filter_network    = "/proc/net/tcp6"
    $filter_diagnostic = "chkrootkit"

  condition:
    filesize < 256KB and
    uint32be(0) == 0x7F454C46 and uint16(4) == 0x0102 and uint16(16) == 3 and
    all of ($setting_*) and any of ($filter_*)
}
