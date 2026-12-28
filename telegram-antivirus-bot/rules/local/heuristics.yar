/*
    Heuristic rules maintained in this repository. They describe techniques, not
    malware families, so a match is reported as SUSPICIOUS and never MALICIOUS.
*/

private rule IsPE
{
    condition:
        uint16(0) == 0x5A4D
}

rule Heuristic_PowerShell_Encoded_Hidden
{
    meta:
        description = "PowerShell started with an encoded command and a hidden window or bypassed policy"
        category    = "script"
    strings:
        $ps     = "powershell" ascii wide nocase
        $enc    = /-e(nc|ncodedcommand)?\s+["']?[A-Za-z0-9+\/]{60,}/ ascii wide nocase
        $hidden = /-w(in|indowstyle)?\s+(hidden|1)\b/ ascii wide nocase
        $bypass = /-e(p|xec|xecutionpolicy)\s+bypass/ ascii wide nocase
    condition:
        filesize < 5MB and not IsPE and $ps and $enc and ($hidden or $bypass)
}

rule Heuristic_Script_Download_And_Execute
{
    meta:
        description = "Script downloads content and runs it directly from memory"
        category    = "script"
    strings:
        $get1 = "DownloadString(" ascii wide nocase
        $get2 = "DownloadData(" ascii wide nocase
        $run1 = "Invoke-Expression" ascii wide nocase
        $run2 = /\bIEX\s*[\(\$]/ ascii wide nocase
        $run3 = "Reflection.Assembly]::Load" ascii wide nocase
    condition:
        filesize < 5MB and not IsPE and any of ($get*) and any of ($run*)
}

rule Heuristic_Shell_Reverse_Connection
{
    meta:
        description = "Shell command line that connects an interactive shell to a remote host"
        category    = "script"
    strings:
        $a = /(ba)?sh\s+-i\s+[0-9]?>&\s*\/dev\/tcp\/[0-9a-zA-Z.\-]+\/[0-9]+/
        $b = /\bnc(at)?\s+(-[a-z]+\s+)*-e\s+\/bin\/(ba)?sh\b/
    condition:
        filesize < 5MB and uint32(0) != 0x464C457F and any of them
}

rule Heuristic_PHP_Eval_Request
{
    meta:
        description = "PHP code evaluates data taken from the request, typical of web shells"
        category    = "webshell"
    strings:
        $php  = "<?php" ascii nocase
        $eval = /\b(eval|assert|system|passthru|shell_exec)\s*\(\s*(@?\s*(base64_decode|gzinflate|str_rot13)\s*\(\s*)*\$_(GET|POST|REQUEST|COOKIE)\b/ ascii nocase
    condition:
        filesize < 5MB and $php and $eval
}

rule Heuristic_WSH_Obfuscated_Launcher
{
    meta:
        description = "Windows script builds commands from character codes and starts a shell"
        category    = "script"
    strings:
        $wsh  = "WScript.Shell" ascii wide nocase
        $run  = /\.(Run|Exec)\s*\(?/ ascii wide nocase
        $code = /(fromCharCode|Chr[W]?)\s*\(\s*[0-9]+\s*\)?\s*([,&+]\s*(Chr[W]?\s*\(\s*)?[0-9]+\s*\)?\s*){10,}/ ascii wide nocase
    condition:
        filesize < 5MB and not IsPE and all of them
}
