rule EICAR_Antivirus_Test_File
{
    meta:
        author      = "telegram-antivirus-bot"
        description = "EICAR antivirus test file (harmless, used to verify that detection works)"
        reference   = "https://www.eicar.org/download-anti-malware-testfile/"
        category    = "test-file"
    strings:
        // Hexadecimal so that this rule file is not itself detected as EICAR.
        $body = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 }
    condition:
        $body at 0 and filesize < 256
}
