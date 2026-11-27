/*
    Cyber Resilience Authority bundled YARA rules (original rules written for Cyber Resilience Authority static triage).

    These rules are deliberately narrow triage signatures, not a comprehensive malware
    corpus. Each rule carries:
        description  what the rule looks for
        severity     low | medium | high  (maps directly to the finding severity)
        author       Cyber Resilience Authority
        family       only when the indicators are genuinely specific to one family
*/

rule CRA_Ransom_Note_Phrases
{
    meta:
        description = "Ransom-note wording: an announcement that files were encrypted plus a decryption offer or tamper warning"
        severity = "high"
        author = "Cyber Resilience Authority"
        date = "2026-11-17"

    strings:
        $enc1 = "files have been encrypted" nocase ascii wide
        $enc2 = "files are encrypted" nocase ascii wide
        $enc3 = "files were encrypted" nocase ascii wide
        $enc4 = "we have encrypted your" nocase ascii wide
        $enc5 = "network has been encrypted" nocase ascii wide
        $rec1 = "to decrypt your files" nocase ascii wide
        $rec2 = "to recover your files" nocase ascii wide
        $rec3 = "to restore your files" nocase ascii wide
        $rec4 = "decryption key" nocase ascii wide
        $rec5 = "decryption tool" nocase ascii wide
        $warn1 = "do not rename" nocase ascii wide
        $warn2 = "do not try to decrypt" nocase ascii wide
        $warn3 = "do not modify encrypted files" nocase ascii wide

    condition:
        filesize < 25MB and 1 of ($enc*) and 1 of ($rec*, $warn*)
}

rule CRA_Recovery_Inhibition_Commands
{
    meta:
        description = "Two or more different commands that delete shadow copies/backups or disable Windows recovery (ATT&CK T1490)"
        severity = "high"
        author = "Cyber Resilience Authority"
        date = "2026-11-17"

    strings:
        $vss = /vssadmin(\.exe)?["']?\s+delete\s+shadows/ nocase ascii wide
        $wmic = /wmic(\.exe)?["']?\s+shadowcopy\s+delete/ nocase ascii wide
        $wbadmin = /wbadmin(\.exe)?["']?\s+delete\s+(catalog|systemstatebackup|backup)/ nocase ascii wide
        $bcd_recovery = /recoveryenabled\s+(no|off)/ nocase ascii wide
        $bcd_boot = /bootstatuspolicy\s+ignoreallfailures/ nocase ascii wide
        $ps_shadow = /win32_shadowcopy[^\r\n]{0,80}(\.delete\(\)|remove-ciminstance)/ nocase ascii wide

    condition:
        2 of them
}

rule CRA_PE_Shadow_Deletion_With_Crypto_API
{
    meta:
        description = "PE file that embeds a shadow-copy/backup deletion command and imports encryption and file-enumeration APIs"
        severity = "high"
        author = "Cyber Resilience Authority"
        date = "2026-11-17"

    strings:
        $vss1 = "delete shadows" nocase ascii wide
        $vss2 = "shadowcopy delete" nocase ascii wide
        $vss3 = "delete catalog" nocase ascii wide
        $vss4 = /resize\s+shadowstorage/ nocase ascii wide
        $api1 = "CryptEncrypt" fullword ascii
        $api2 = "CryptGenKey" fullword ascii
        $api3 = "CryptImportKey" fullword ascii
        $api4 = "BCryptEncrypt" fullword ascii
        $api5 = "BCryptGenerateSymmetricKey" fullword ascii
        $api6 = "CryptDeriveKey" fullword ascii
        $enum1 = "FindFirstFileW" fullword ascii
        $enum2 = "FindFirstFileExW" fullword ascii
        $enum3 = "FindNextFileW" fullword ascii
        $enum4 = "GetLogicalDrives" fullword ascii

    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550
        and 1 of ($vss*) and 1 of ($api*) and 1 of ($enum*)
}

rule CRA_Tor_Payment_Note
{
    meta:
        description = "Tor hidden-service contact combined with cryptocurrency payment and decryption wording"
        severity = "high"
        author = "Cyber Resilience Authority"
        date = "2026-11-17"

    strings:
        $onion = /[a-z2-7]{16}([a-z2-7]{40})?\.onion/ nocase ascii wide
        $tor = "tor browser" nocase ascii wide
        $pay1 = "bitcoin" nocase ascii wide
        $pay2 = "BTC" fullword ascii wide
        $pay3 = "monero" nocase ascii wide
        $dec1 = "decrypt" nocase ascii wide
        $dec2 = "unlock your files" nocase ascii wide
        $dec3 = "restore your files" nocase ascii wide

    condition:
        filesize < 25MB and ($onion or $tor) and 1 of ($pay*) and 1 of ($dec*)
}

rule CRA_WannaCry_Artifacts
{
    meta:
        description = "Several publicly documented WannaCry (WanaCrypt0r 2.0) artifact strings in one file"
        severity = "high"
        author = "Cyber Resilience Authority"
        family = "WannaCry"
        date = "2026-11-17"

    strings:
        $name1 = "WanaCrypt0r" ascii wide
        $name2 = "@WanaDecryptor@" ascii wide
        $note = "@Please_Read_Me@.txt" ascii wide
        $zip_password = "WNcry@2ol7" ascii wide
        $dropper = "tasksche.exe" ascii wide
        $res1 = "b.wnry" ascii wide
        $res2 = "c.wnry" ascii wide
        $res3 = "s.wnry" ascii wide
        $res4 = "t.wnry" ascii wide
        $res5 = "msg/m_english.wnry" ascii wide

    condition:
        3 of them
}

rule CRA_WannaCry_Encrypted_File_Header
{
    meta:
        description = "File starts with the WANACRY! header that WannaCry writes to files it has encrypted (victim artifact, not the malware itself)"
        severity = "medium"
        author = "Cyber Resilience Authority"
        family = "WannaCry"
        date = "2026-11-17"

    strings:
        $magic = "WANACRY!"

    condition:
        $magic at 0
}
