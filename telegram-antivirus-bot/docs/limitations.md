# Known limitations and next steps

## Detection

* The bot finds known malware and some typical techniques. New or targeted malware can pass
  every engine. It does not replace antivirus software on the device.
* Analysis is purely static. Nothing is emulated or observed while running, and packed
  programs are not unpacked beyond what ClamAV does itself.
* Encrypted files are not inspected, and the bot does not ask for passwords.
* Digital signatures of programs are shown as present, **not** as valid.
* VBA stomping (macros whose source was replaced while the compiled code remains) is
  not detected. The tool for it is GPL-3.0 and was left out.
* DMG, MSI, 16-bit and COM programs only get signature checks and always end as *Partially
  scanned*. [coverage_matrix.md](coverage_matrix.md) lists every format.
* Two of the 310 ReversingLabs files are missing, because they need a YARA feature that the
  Python package does not include: the certificate blocklist and the rule for CVE-2020-0601.
* Links in messages are not followed.

## Operation

* 20 MB per file with Telegram's cloud API. Using a local Bot API server is supported by the
  configuration but untested.
* One bot process per token. Several workers should work with a shared quarantine volume,
  but this was not tested.
* Definitions reload in place, so scans wait a few seconds during that time.
* If the bot crashes between receiving a file and confirming it to Telegram, that file may be
  scanned twice.
* PDF reports contain the glyphs for Latin and Khmer. Other scripts in file names appear as �;
  the message and the JSON report show them correctly.
* The Khmer texts were written without review by a native speaker.

## Recommended next steps

1. Have a native speaker review the Khmer texts, and someone independent review the security.
2. Give the worker its own PostgreSQL role with only the rights it needs.
3. Run the worker under gVisor if strangers may use the bot.
4. Test the local Bot API server if files over 20 MB matter.
5. Export metrics in Prometheus format if you already use Prometheus.
6. Offer password entry for encrypted archives, with the password kept in memory only.
