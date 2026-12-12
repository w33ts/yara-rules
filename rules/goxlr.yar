// File-scanning rule for the GoXLR investigations. Scan original downloads
// and extracted components. Stock runtimes, vendor applications and drivers
// can accompany malicious files. The original package can match even when
// its genuine mixer application does not. Requires YARA's standard hash module.

import "hash"

rule MAL_Win_GoXLR_All_In_One {
  meta:
    author        = "w33t"
    description   = "Detects known malicious GoXLR download archives, Windows launchers and installer stages, Java payloads, and credential-stealing Discord and Electron scripts."
    category      = "malware"
    date          = "2026-11-29"
    modified      = "2026-11-29"
    reference     = "https://w33t.io/blog/goxlr-twitch-and-a-very-bad-audio-recommendation"
    reference_2   = "https://w33t.io/blog/the-goxlr-site-came-back-and-discord-wants-your-password-again"
    reference_3   = "https://github.com/destiny-creates/GOXLR-malware-family"
    reference_4   = "https://www.syscfg.sh/research/goxlr-live-fake-installer-stealer"
    scope         = "Observed campaign packages and extracted components across seven GoXLR-branded sites; a hit does not establish a common malware family or operator."

  strings:
    // Deflated ZIP central-directory record. The last such record describes the launcher.
    $zip_central          = { 50 4B 01 02 [4] 00 00 08 00 }
    // Each local header includes CRC32, sizes, name and 24 compressed bytes. DOS time varies.
    // goxlr-utility-1.3.1/goxlr-utility-1.3.1.exe
    $zip_local_studio131  = {
      50 4B 03 04 14 00 00 00 08 00 [4]
      03 1E FE 0A A6 63 BD 03 43 2C F0 05 2B 00 00 00
      67 6F 78 6C 72 2D 75 74 69 6C 69 74 79 2D 31 2E 33 2E 31 2F 67 6F 78 6C
      72 2D 75 74 69 6C 69 74 79 2D 31 2E 33 2E 31 2E 65 78 65
      DC 5D 0B 5C 54 59 19 9F 61 50 58 5F 83 9B 95 16 D5 50 53 E1 66 C5 A4 15
    }
    // goxlr-utility-1.6.2/goxlr-utility-1.6.2.exe
    $zip_local_studio162a = {
      50 4B 03 04 14 00 00 00 08 00 [4]
      C9 3D D7 B3 E4 C2 BD 03 D4 87 F0 05 2B 00 00 00
      67 6F 78 6C 72 2D 75 74 69 6C 69 74 79 2D 31 2E 36 2E 32 2F 67 6F 78 6C
      72 2D 75 74 69 6C 69 74 79 2D 31 2E 36 2E 32 2E 65 78 65
      DC 5D 0B 58 54 59 1D 9F 61 50 58 5F 83 9B 95 16 D5 50 53 8B 66 C5 A4 15
    }
    // GoXLR-Utility/GoXLR-1.6.2.exe
    $zip_local_studio162b = {
      50 4B 03 04 14 00 00 00 08 00 [4]
      C4 7F 6E 2A 0D C1 BD 03 CE 88 F0 05 1D 00 00 00
      47 6F 58 4C 52 2D 55 74 69 6C 69 74 79 2F 47 6F 58 4C 52 2D 31 2E 36 2E
      32 2E 65 78 65
      DC 5D 09 74 53 59 19 4E 9A 42 2B CB A4 38 A8 A0 55 53 8D 1A 46 D4 46 50
    }
    // goxlr-utility-1.2.4.exe
    $zip_local_store      = {
      50 4B 03 04 14 00 00 00 08 00 [4]
      A5 84 F0 05 61 17 28 01 3A 2E 30 01 17 00 00 00
      67 6F 78 6C 72 2D 75 74 69 6C 69 74 79 2D 31 2E 32 2E 34 2E 65 78 65
      EC FD 07 5C 53 C9 F7 30 0E DF 84 80 80 D1 A0 A2 A2 A2 46 8D 0A 56 B0 2D
    }
    // GoXLR-App-1.6.4.014.exe
    $zip_local_sbs        = {
      50 4B 03 04 14 00 00 00 08 00 [4]
      54 25 AD 40 7C 4E 0C 03 F4 1B 0F 03 17 00 00 00
      47 6F 58 4C 52 2D 41 70 70 2D 31 2E 36 2E 34 2E 30 31 34 2E 65 78 65
      EC FD 09 78 54 45 D6 30 00 DF DE 48 43 12 6E B3 34 44 45 89 D2 68 30 2E
    }
    // GoXLR-Setup.exe
    $zip_local_hyphen     = {
      50 4B 03 04 14 00 00 00 08 00 [4]
      52 5B B1 90 15 C7 B2 05 B0 39 E2 07 0F 00 00 00
      47 6F 58 4C 52 2D 53 65 74 75 70 2E 65 78 65
      DC 5D 09 74 53 59 19 4E 9A 42 3B 2C 93 A2 A8 A0 55 53 8D 1A 46 D4 46 50
    }
    // Goxlr-Addons-X64.exe
    $zip_local_net        = {
      50 4B 03 04 14 00 00 00 08 00 [4]
      8F 5E E8 4D 2F C5 28 05 0A D3 90 06 14 00 00 00
      47 6F 78 6C 72 2D 41 64 64 6F 6E 73 2D 58 36 34 2E 65 78 65
      DC 5D 09 5C 54 55 17 9F 61 10 48 D1 C1 25 C3 22 1B 72 D4 C1 CC 18 D1 C2
    }
    // GoXLR_App/GoXLRApp_x64.exe
    $zip_local_app        = {
      50 4B 03 04 14 00 00 00 08 00 [4]
      83 EF 27 8C 20 F9 5C 05 C7 0D 5D 05 1A 00 00 00
      47 6F 58 4C 52 5F 41 70 70 2F 47 6F 58 4C 52 41 70 70 5F 78 36 34 2E 65
      78 65
      EC 5C 7F 7C 14 C5 15 DF FB 95 1C C9 5D EE 80 8B 86 9F 06 08 42 1B A4 69
    }

    // Prefixes of two separate Brotli members in the pkg executable.
    $studio_bin_manifest        = { 1B 06 02 00 2C 0E 78 33 5F 00 D6 E4 6A 1C 0C AC 93 FE 76 B5 2E D5 9B EB }
    // The decoded directory lists launcher.js, _vault.js and vault-crypto.js.
    $studio_bin_vault_directory = { 1B 4A 00 18 44 B7 79 FD BB CB F3 89 90 28 9F 08 0D AD 20 A7 1C 30 B7 80 }

    $vault_entry         = "C:\\\\snapshot\\\\launcher\\\\launcher.js"
    $vault_vault         = "\"_vault.js\":"
    $vault_crypto        = "\"vault-crypto.js\":"
    $vault_class_backup  = "g/factory/main/src/stub/BackupCodesHunter.class"
    $vault_class_terms   = "g/factory/main/src/stub/HarvestKeywords.class"
    $vault_class_folders = "g/factory/main/src/stub/UserFolderPaths.class"
    $vault_stub_path     = "g/factory/main/src/stub/"

    $swap_entry  = "To8Vq5zv0eBW.class"
    $swap_nss    = "To8Vq5zv0eBW$NssLib.class"
    $swap_fabric = "SwapFabricMod.class"
    $swap_forge  = "SwapForgeMod.class"

    // The first two bytes identify a compressed binary (b) or Python script (s) in the table of contents.
    $sbs_pi_hidden     = "\x01bgoxlr.setp.exe\x00"
    $sbs_pi_foreground = /\x01bGoXLR-[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,4}\.exe\x00/
    $sbs_pi_script     = "\x01stemp_launcher\x00"
    $sbs_pi_cookie     = { 4D 45 49 0C 0B 0A 0B 0E }

    $mine_pe_loader  = "JavaStealerNode\\\\launcher.js"
    $mine_pe_jar     = "Minesweep.jar"
    $mine_pe_runtime = "jre8.zip"
    $mine_jar_entry  = "dev/spark/Main.class"
    $mine_jar_jda    = "net/dv8tion/jda/api/JDA.class"
    $mine_jar_webcam = "com/github/sarxos/webcam/Webcam.class"
    $mine_spark      = "dev/spark/"

    // CONSTANT_Utf8 tag, big-endian byte count, then the entire method name.
    $spark_tokens_first = "\x01\x00\x16lambda$processTokens$0"
    $spark_tokens_last  = "\x01\x00\x16lambda$processTokens$3"
    $spark_badges       = "\x01\x00\x14lambda$fetchBadges$4"

    $sfx_rar5    = { 52 61 72 21 1A 07 01 00 }
    $sfx_workdir = "Path=%temp%\r\n"
    $sfx_pair    = "Setup=goxlr-utility_1.2.4.exe\r\nSetup=goxlr-utility-1.2.4.exe\r\n"
    $sfx_mode    = "Silent=1\r\nOverwrite=2"

    $santa_pe_build          = "Bot\\\\temp_builds\\\\santa-WEEK-"
    $santa_pe_pkg            = "REQUIRE_COMMON, VIRTUAL_FILESYSTEM, DEFAULT_ENTRYPOINT, SYMLINKS, DICT"
    $santa_js_header         = "const _0x"
    $santa_js_santa          = "__santaRun"
    $santa_js_dispatch       = "postToDualhookOnly"
    $santa_collection_logins = "uniquePasswordsFromLogins"
    $santa_collection_wallet = "zipWalletFolder"

    $sbs_js_entry    = "#!/usr/bin/env node"
    $sbs_js_paypal   = "function collectPaypalProfile("
    $sbs_js_sessions = "function collectChromiumSessions("
    $sbs_js_deadline = "collect deadline hit, sending what we have"

    // Build-specific entry prologues from the two separately archived ASARs.
    $vexx_wrap_a      = "function _0x47db(_0x4d0da8,_0x29b40d)"
    $vexx_wrap_b      = "\x28function(_0x38da00,_0x3740f2){var _0x6a7139="
    $vexx_cipher      = "['createDecipheriv']('aes-256-cbc',"
    $vexx_asar        = "{\"files\":"
    $vexx_asar_name   = "\"name\": \"audiodrivers\""
    $vexx_js_iife     = "\x28function(_0x"
    $vexx_core_upload = "vexxPostZipDiscordThenGofile"
    $vexx_core_token  = "vexxTryAddDiscordToken"
    $vexx_core_hook   = "vexxDiscordWebhookPostJson"

    $discord_hook_pw     = "PasswordChanged(requestData.new_password, requestData.password, responseData.token"
    $discord_hook_backup = "BackupCodesViewed(responseData.backup_codes || [], token)"
    $discord_hook_qr     = "details.url.startsWith(\"wss://remote-auth-gateway\")"
    $discord_handoff     = "module\x2eexports = require(\"./core.asar\");"

    // A new compressor may change the byte-level ZIP signatures above. Match both records for these verified members.
    $repack_a = "goxlr-utility-1.6.2/goxlr-utility-1.6.2.exe"
    $repack_b = "GoXLR-Utility/GoXLR-1.6.2.exe"

    // Studio runtime ZIP, Java decoy UI and its Discord hook module.
    $runtime_blob     = "app\\p"
    $runtime_cfg      = "app\\node.cfg"
    $runtime_java     = "runtime\\bin\\javaw.exe"
    $vault_ui_fake    = "g/factory/main/src/stub/GoxlrFakeInstaller.class"
    $vault_ui_lure    = "g/factory/main/src/stub/GoxlrUtilityLauncher.class"
    $decoy_class      = "g/factory/main/src/stub/GoxlrUtilityLauncher"
    $decoy_start      = "startAfterFakeUi"
    $decoy_progress   = "tickSmoothProgress"
    $decoy_cache      = "isCachedInstaller"
    $rat_class        = "g/factory/main/src/stub/a4"
    $rat_inject       = "lambda$doDiscordInject$"
    $rat_proxy        = "lambda$doSocksConnect$"
    $studio_js_prefix = "\x28function(){\ntry{\nvar electron=require('electron'),fs=require('fs'),path=require('path');"
    $studio_js_event  = "electron.app.on('browser-window-created'"
    $studio_js_login  = "fs.writeFileSync(path.join(TMP,'dc_login.json')"
    $studio_js_token  = "fs.writeFileSync(path.join(TMP,'dc_token.json')"
    $studio_js_hook   = "JSON.stringify(window.__loginCreds||{})"

    // First and last 24 bytes of each archived Studio app/p, paired below with its exact file size.
    $sealed_131_head  = { 13 38 F6 9A 64 A3 32 78 80 D1 9D 67 9A 0E 69 F2 A6 74 5D 78 93 3E 7B 20 }
    $sealed_131_tail  = { 1B 2D 38 04 4E 48 F9 E4 50 6F 01 D1 AC E0 4B FC 71 E9 E2 71 6E 0D B4 6B }
    $sealed_162a_head = { 13 99 4C 05 23 C5 3F CB 57 E0 62 FC A6 5D 0C FA 91 89 7C ED A5 A8 2B 45 }
    $sealed_162a_tail = { BF 33 09 B4 7F 4B F3 FE 4C 86 0F AB 1D 15 58 0B F6 51 99 28 A9 03 B6 37 }
    $sealed_162b_head = { 13 98 CC 5A ED E9 6B A2 A1 F9 AC 19 37 A2 90 D4 83 BF F1 EB AA 3C 73 41 }
    $sealed_162b_tail = { C2 CB 15 89 9B 63 A9 4F 96 4D 8B 89 6A 76 96 5E AA 5D 6E 9D 84 AD 01 DB }

    // SBS hidden executable and SEA scripts; the two observed Vexx application archives.
    // The decoded Node SEA launcher uses both paths before it unwraps the collector.
    $sbs_sea_log     = "path.join(os.tmpdir(), 'nd.log')"
    $sbs_sea_dst     = "path.join(startDir, 'cachehost.exe')"
    $sbs_sea_dir     = "'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'"
    $sbs_sea_stage   = { 20 DA 43 01 01 00 00 00 01 09 00 00 00 00 00 00 00 73 74 61 67 65 31 2E 6A 73 }
    $sbs_sea_iife    = "\x28function() {\n"
    // Matched slices of the LZMA2 block that decompresses to the Vexx JavaScript inside app.asar.
    $vexx_7z         = { 37 7A BC AF 27 1C 00 04 }
    $vexx_nsis       = "NullsoftInst"
    $vexx_lzma_one_a = { 29 FA A8 63 F4 AA 3D 27 49 0D 5A 46 63 D8 F6 59 F2 D8 B7 18 FA 64 99 D1 }
    $vexx_lzma_one_b = { 0C 46 B8 8E CB 97 89 90 4D DA 38 AB A8 8E 5D 71 0C 0B 0C DE E2 DA D8 1B }
    $vexx_lzma_two_a = { 2B B9 86 34 4C F1 E1 AD C5 3B BD 24 00 A8 C6 4F 67 43 CE 31 22 5F FE 43 }
    $vexx_lzma_two_b = { FA 4A 22 44 12 D2 6E B1 6D 57 9B 06 08 98 B3 7B F1 E8 F7 A2 A2 66 5E 30 }

    // Intermediate Vexx scripts, the SBS Python launcher, and the Store Java entry class.
    $vexx_mid_stage    = "global.decrypted \x3d decrypted" ascii
    $vexx_mid_tail     = "bmV3IEZ1bmN0aW9uKCJyZXF1aXJlIiwgZGVjcnlwdGVk" ascii
    $vexx_mid_may10    = "OpUBIMy5XSygmF8gXgsipWOX" ascii
    $vexx_mid_may14    = "F9wfYFno+yvHKEkfWQ4Mnhm9" ascii
    $sbs_py_script     = "temp_launcher.py" ascii
    $sbs_py_hidden     = "goxlr.setp.exe" ascii
    $sbs_py_folder     = "GoXLR_Manager" ascii
    $sbs_py_local      = "hidden_exe_permanent_path" ascii
    $store_class_name  = "\x01\x00\x0cTo8Vq5zv0eBW" ascii
    $store_class_hook  = "\x01\x00\x0cindex.js.bak" ascii
    $store_class_cache = "\x01\x00\x11RuntimeBroker.jar" ascii

    // Campaign-specific V8 cached code and the decrypted Studio launcher script.
    // V8 bytecode from the November .live package, weekly Santa build.
    $v8_li_path = "\\Bot\\temp_builds\\santa-WEEK-"
    $v8_li_el   = "__santa_el"

    $v8_li_tk             = "DISCORD_LDB_TOKEN_REGEX"
    // The .studio cached entry decrypts the adjacent vault with this set.
    $v8_launch_path       = "C:\\snapshot\\launcher\\launcher.js"
    $v8_launch_vault      = "./_vault"
    $v8_launch_crypto     = "./vault-crypto"
    $v8_launch_kdf        = "pbkdf2Sync"
    $v8_launch_gcm        = "setAuthTag"
    // The three known _vault.js module exports contain separate build IDs.
    $v8_id_path           = "C:\\snapshot\\launcher\\_vault.js"
    $v8_id_symbol         = "BUILD_ID"
    $v8_id_a              = "f82cc160316fb3ee"
    $v8_id_b              = "44c81d058efc76f8"
    $v8_id_c              = "009d29e6befb3e7e"
    // Custom sealed-vault helper in these samples.
    $v8_seal_path         = "C:\\snapshot\\launcher\\vault-crypto.js"
    $v8_seal_flag         = "FLAG_BROTLI_PLAIN"
    $v8_seal_error        = "invalid sealed payload: too short"
    $v8_seal_legacy       = "deriveKeyLegacy"
    // Minesweep V8 launcher in the April and May .net files and November's hyphenated-site build.
    $v8_spark_path        = "C:\\snapshot\\JavaStealerNode\\launcher.js"
    $v8_spark_out         = "OutboundLauncher"
    $v8_spark_jar         = "Minesweep.jar not found."
    $v8_spark_jar_tr      = "Minesweep.jar bulunamadi."
    $v8_spark_jre         = "ensureJreExtracted"
    // Statically decrypted original Studio JavaScript from all three samples.
    $studio_script_main   = "process.env.NODE_RT_MAIN = 'g.factory.main.src.stub.c';"
    $studio_script_stage  = "path.join(os.tmpdir(), 'cv_cache', hash + '.dat')"
    $studio_script_unseal = "const { openBuffer } = require('./vault-crypto');"

  condition:
    // Distribution ZIPs and JARs begin with a ZIP local header.
    (uint32(0) == 0x04034b50 and (
        // Eight original delivery archives. The compressed prefix and both directory records must agree.
        (filesize > 18MB and filesize < 128MB and
          // End-of-central-directory signature, empty comment and directory boundaries.
          uint32(filesize - 22) == 0x06054b50 and uint16(filesize - 2) == 0 and
          uint32(filesize - 6) + uint32(filesize - 10) == filesize - 22 and
          uint32(uint32(filesize - 6)) == 0x02014b50 and
          $zip_central and @zip_central[#zip_central] >= uint32(filesize - 6) and
          @zip_central[#zip_central] + 46 < filesize - 22 and
          for any of ($zip_local_*): (
            $ in (0..64) and
            uint32(@zip_central[#zip_central] + 42) == @ and
            uint32(@zip_central[#zip_central] + 16) == uint32(@ + 14) and
            uint32(@zip_central[#zip_central] + 20) == uint32(@ + 18) and
            uint32(@zip_central[#zip_central] + 24) == uint32(@ + 22) and
            uint16(@zip_central[#zip_central] + 28) == uint16(@ + 26)
          )) or
        // The same named 1.6.2 launcher, recompressed. Link actual local and central member records.
        (filesize > 18MB and filesize < 256MB and
          for any of ($repack_*): (
            # >= 2 and # <= 32 and for any c in (1..#): (
              uint32(@[c] - 46) == 0x02014b50 and uint16(@[c] - 18) == ![c] and
              ((![c] == 43 and uint32(@[c] - 30) == 0xb3d73dc9 and uint32(@[c] - 22) == 99649492) or
                (![c] == 29 and uint32(@[c] - 30) == 0x2a6e7fc4 and uint32(@[c] - 22) == 99649742)) and
              uint32(@[c] - 26) > 18MB and for any l in (1..#): (
                @[l] == uint32(@[c] - 4) + 30 and uint32(@[l] - 30) == 0x04034b50 and
                uint16(@[l] - 4) == ![l] and uint16(@[l] - 22) == uint16(@[c] - 36) and
                uint32(@[l] - 16) == uint32(@[c] - 30) and uint32(@[l] - 12) == uint32(@[c] - 26) and
                uint32(@[l] - 8) == uint32(@[c] - 22) and
                @[l] + ![l] + uint16(@[l] - 2) + uint32(@[l] - 12) <= @[c] - 46
              )
            )
          )) or
        // Inner Studio runtime archive. Two names alone also occur in clean Java runtimes.
        (filesize < 100MB and $runtime_cfg and $runtime_java and
          #runtime_blob <= 64 and for any i in (1..64): (
            uint32(@runtime_blob[i] - 46) == 0x02014b50 and uint16(@runtime_blob[i] - 18) == !runtime_blob[i] and
            uint32(uint32(@runtime_blob[i] - 4)) == 0x04034b50 and
            uint32(uint32(@runtime_blob[i] - 4) + 14) == uint32(@runtime_blob[i] - 30) and
            uint32(uint32(@runtime_blob[i] - 4) + 22) == uint32(@runtime_blob[i] - 22) and
            ((uint32(@runtime_blob[i] - 30) == 0x19277b6e and uint32(@runtime_blob[i] - 22) == 8063904) or
              (uint32(@runtime_blob[i] - 30) == 0xb9d49ba0 and uint32(@runtime_blob[i] - 22) == 8090828) or
              (uint32(@runtime_blob[i] - 30) == 0x6f7a7a55 and uint32(@runtime_blob[i] - 22) == 8090424))
          )) or
        // Studio JAR. Its dense namespace or real directory entries for UI and harvesting classes.
        (filesize < 160MB and (
            (all of ($vault_class_*) and uint32(@vault_class_backup - 30) == 0x04034b50 and #vault_stub_path >= 100) or
            (for any of ($vault_ui_*): (
                # <= 64 and for any i in (1..#): (uint32(@[i] - 46) == 0x02014b50 and uint16(@[i] - 18) == ![i] and
                  uint32(@[i] - 22) >= 1KB and uint32(uint32(@[i] - 4)) == 0x04034b50 and
                  uint16(uint32(@[i] - 4) + 26) == ![i])
              ) and for 2 of ($vault_class_*): (
                # <= 64 and for any i in (1..#): (uint32(@[i] - 46) == 0x02014b50 and uint16(@[i] - 18) == ![i] and
                  uint32(@[i] - 22) >= 1KB and uint32(uint32(@[i] - 4)) == 0x04034b50 and
                  uint16(uint32(@[i] - 4) + 26) == ![i])
              ))
          )) or
        (filesize < 180MB and all of ($mine_jar_*) and uint32(@mine_jar_entry - 30) == 0x04034b50 and #mine_spark >= 256)
      )) or

    // Windows executables. Verify both DOS and PE signatures before inspecting package data.
    (uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and (
        (all of ($studio_bin_*)) or
        (filesize < 160MB and $vault_entry and $vault_vault in (@vault_entry..@vault_entry + 4096) and
          $vault_crypto in (@vault_vault..@vault_vault + 256)) or
        (filesize < 180MB and $mine_pe_loader in (filesize - 1048576..filesize) and
          $mine_pe_runtime in (@mine_pe_jar - 64..@mine_pe_jar + 64)) or
        (filesize > 4KB and filesize < 128MB and $sbs_pi_cookie in (filesize - 4096..filesize) and
          all of ($sbs_pi_hidden, $sbs_pi_foreground, $sbs_pi_script) in (filesize - 4096..filesize)) or
        (filesize < 160MB and $sfx_rar5 and $sfx_workdir in (@sfx_rar5..@sfx_rar5 + 4096) and
          $sfx_pair at (@sfx_workdir + !sfx_workdir) and $sfx_mode at (@sfx_pair + !sfx_pair)) or
        (filesize > 1MB and filesize < 100MB and $santa_pe_pkg and
          $santa_pe_build in (filesize - 1048576..filesize))
      )) or

    // A purpose-built Launch4j EXE appends this same ZIP/JAR. Verify the class local records in either file.
    (filesize < 64MB and (uint32(0) == 0x04034b50 or (uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550)) and
      uint32(@swap_entry - 30) == 0x04034b50 and uint32(@swap_nss - 30) == 0x04034b50 and
      (uint32(@swap_fabric - 30) == 0x04034b50 or uint32(@swap_forge - 30) == 0x04034b50)) or

    // Extracted Java bytecode: Spark token handler, Studio installer handoff, or its Discord/SOCKS class.
    (filesize < 1MB and uint32be(0) == 0xcafebabe and (
        ($mine_spark and all of ($spark_tokens_*, $spark_badges)) or
        ($decoy_class and $decoy_start and any of ($decoy_progress, $decoy_cache)) or
        (all of ($rat_*))
      )) or

    // Electron ASAR or extracted script. Source signatures also require their corresponding dispatch or handoff.
    (filesize < 128MB and
      (($vexx_cipher and (any of ($vexx_wrap_*) in (0..128) or
            (uint32(0) == 4 and $vexx_asar at 16 and $vexx_asar_name and any of ($vexx_wrap_*)))) or
        ($vexx_js_iife in (0..128) and all of ($vexx_core_*)))) or
    (filesize < 4MB and $santa_js_header in (0..128) and $santa_js_santa and $santa_js_dispatch and
      any of ($santa_collection_*)) or
    (filesize < 2MB and $sbs_js_entry in (0..128) and all of ($sbs_js_paypal, $sbs_js_sessions, $sbs_js_deadline)) or
    (filesize > 256 and filesize < 512KB and $discord_handoff in (filesize - 256..filesize) and
      all of ($discord_hook_*) and @discord_hook_pw < @discord_handoff and
      @discord_hook_backup < @discord_handoff and @discord_hook_qr < @discord_handoff) or
    ($studio_js_prefix at 0 and all of ($studio_js_event, $studio_js_login, $studio_js_token, $studio_js_hook) in (0..16384)) or

    // Sealed Studio app/p has no stable family magic. Pair matching ends and file length per sample.
    (filesize == 8063904 and $sealed_131_head at 0 and $sealed_131_tail at (filesize - 24)) or
    (filesize == 8090828 and $sealed_162a_head at 0 and $sealed_162a_tail at (filesize - 24)) or
    (filesize == 8090424 and $sealed_162b_head at 0 and $sealed_162b_tail at (filesize - 24)) or

    // SBS hidden executable and SEA scripts; the two observed Vexx application archives.
    (
      (
        all of ($sbs_sea_log, $sbs_sea_dst, $sbs_sea_dir) and
        (
          $sbs_sea_iife at 0 or
          $sbs_sea_stage at 0 or
          (uint16(0) == 0x5A4D and $sbs_sea_stage)
        )
      ) or
      (
        uint16(0) == 0x5A4D and filesize == 22285312 and
        uint32(992) == 0x21585055 and
        hash.sha256(0, filesize) == "ed731c84736a02491cb67ea437ef784d83fb691fb4b9e291ab5a8f902e2137aa"
      ) or
      (
        ($vexx_7z at 0 or (uint16(0) == 0x5A4D and $vexx_nsis in (0..1048576))) and
        $vexx_7z in (0..1048576) and
        (
          ($vexx_lzma_one_a at (@vexx_7z + 17290330) and $vexx_lzma_one_b at (@vexx_7z + 17392730)) or
          ($vexx_lzma_two_a at (@vexx_7z + 17282138) and $vexx_lzma_two_b at (@vexx_7z + 17384538))
        )
      )
    ) or

    // Intermediate Vexx scripts, the SBS Python launcher, and the Store Java entry class.
    (
      (
        filesize > 1MB and filesize < 4MB and
        $vexx_mid_stage in (0..4096) and
        ($vexx_mid_may10 in (0..4096) or $vexx_mid_may14 in (0..4096)) and
        $vexx_mid_tail in (filesize - 4096..filesize)
      ) or (
        filesize < 64KB and
        (uint32(0) == 0x000000e3 or
          (uint32(0) == 0x0a0d0da7 and uint32(16) == 0x000000e3)) and
        all of ($sbs_py_*)
      ) or (
        filesize < 1MB and uint32be(0) == 0xcafebabe and
        all of ($store_class_*)
      )
    ) or

    // Campaign-specific V8 cached code and the decrypted Studio launcher script.
    (
      (
        uint16(2) == 0xc0de and filesize < 2MB and
        (
          ($santa_js_santa and all of ($v8_li_*)) or all of ($v8_launch_*) or
          ($v8_id_path and $v8_id_symbol and 1 of ($v8_id_a, $v8_id_b, $v8_id_c)) or
          all of ($v8_seal_*) or ($v8_spark_path and $v8_spark_out and $v8_spark_jre and any of ($v8_spark_jar*))
        )
      ) or (
        filesize < 32KB and uint32(0) == 0x65737527 and all of ($studio_script_*)
      )
    ) or

    // October goxlr.live: exact files published by syscfg. These two originals
    // were unavailable for local positive testing. Size guards limit hashing.
    (
      (filesize == 70244793 and uint32(0) == 0x04034B50 and
        hash.sha256(0, filesize) == "5822dee5d9daa2b20db2e93d090591048c11f176fc34303e18fc53758f31a4c5") or
      (filesize == 70551177 and uint16(0) == 0x5A4D and
        hash.sha256(0, filesize) == "3515d86cf7bfae6d204a436124f3de43f9988650459b5cac4f78a9fdefdc3bef")
    )
}
