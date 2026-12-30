"""English messages. Telegram HTML is allowed; parameters are escaped by callers."""

MESSAGES: dict[str, str] = {
    "start": (
        "👋 <b>File scanner</b>\n\n"
        "Send me a file and I will check it with several malware detection engines. "
        "Files are analysed without ever being opened or run, and deleted right after the scan.\n\n"
        "• Largest file: {limit} MB\n"
        "• Send images as a <i>file</i> to keep the original data\n\n"
        "No scanner finds all malware. A result without detections is not proof that a file is safe.\n\n"
        "/help lists all commands."
    ),
    "help": (
        "<b>Commands</b>\n"
        "/scan – check a file (or reply with /scan to a file)\n"
        "/status – scans in progress\n"
        "/history – your earlier scans\n"
        "/report – latest report, or <code>/report ID</code>\n"
        "/cancel – cancel your pending scans\n"
        "/settings – language and report options\n"
        "/privacy – what is stored and for how long\n\n"
        "<b>Supported files</b>\n"
        "Programs, Office and PDF documents, archives, scripts, source code, mobile apps and media. "
        "Other formats get signature checks only and are reported as such.\n\n"
        "Password-protected files cannot be inspected."
    ),
    "help_admin": (
        "\n\n<b>Administration</b>\n"
        "/admin – dashboard and user access\n"
        "/health – engine status\n"
        "/stats – usage statistics\n"
        "/update – update virus definitions"
    ),
    "scan_prompt": "📎 Send the file you want to check (up to {limit} MB).",
    "send_file_hint": "Please send a file. Links and text messages are not scanned.",
    "privacy": (
        "🔒 <b>Privacy</b>\n\n"
        "<b>Files</b> are kept only while they are scanned and then deleted. They are never sent to "
        "other services and never sent back to you.\n\n"
        "<b>Stored for {days} days:</b> file name, size, type, SHA-256 hash and scan results.\n"
        "<b>Stored about you:</b> your numeric Telegram ID and your settings. Not your name.\n\n"
        "<b>Identical files:</b> results may be reused for another user who sends the same file. "
        "They do not learn who sent it before, or its name.\n\n"
        "<b>Security log:</b> administrative actions and refused access attempts, {audit_days} days.\n\n"
        "{reputation}"
    ),
    "privacy_rep_off": "<b>Outside services:</b> none are used.",
    "privacy_rep_on": (
        "<b>Outside services:</b> if you enable it in /settings, the SHA-256 hash of your files "
        "(never the file or its name) is sent to {provider}. This is off by default."
    ),
    "btn_delete_data": "🗑 Delete my scan history",
    "delete_confirm": "Delete all your finished scans and reports? This cannot be undone.",
    "delete_yes": "Yes, delete",
    "delete_no": "Keep",
    "deleted": "Deleted {count} scan(s).",
    "delete_kept": "Nothing was deleted.",
    # Access and limits
    "denied": (
        "⛔ You do not have access to this bot.\n\nYour Telegram ID is <code>{user_id}</code>. "
        "An administrator can use it to grant access."
    ),
    "admin_only": "⛔ This command is for administrators.",
    "slow_down": "⏳ Too many requests. Please wait a moment.",
    "error": "⚠️ Something went wrong. Please try again later.",
    "too_large": "❌ This file is too large. The limit is {limit} MB.",
    "empty_file": "❌ This file is empty.",
    "quota": "❌ You have reached the limit of {limit} scans in 24 hours.",
    "pending_limit": "❌ You already have {limit} scans in progress. Please wait until one finishes.",
    "queue_full": "❌ The scanner is busy. Please try again in a few minutes.",
    "no_space": "❌ The scanner is out of temporary storage. Please try again later.",
    "download_failed": "❌ The file could not be downloaded from Telegram. Please send it again.",
    "enqueue_failed": "❌ The scan could not be started. Please try again later.",
    # Progress
    "progress_title": "🔍 <b>{name}</b>",
    "step_received": "File received",
    "step_downloaded": "Download completed",
    "step_queued": "Waiting for a free scanner",
    "step_identifying": "Identifying the file type",
    "step_extracting": "Unpacking the archive",
    "step_scanning": "Antivirus scan and file analysis running",
    "step_reporting": "Creating the report",
    "step_done": "Report created",
    "job_failed": "❌ <b>Scan failed</b> – {name}\n\n{reason}\n\nThe file was <b>not</b> checked. Do not treat it as safe.",
    "fail_file_missing": "The temporary file is no longer available. Please send it again.",
    "fail_stale": "The scan took too long and was stopped. Please send the file again.",
    "fail_internal": "An internal error occurred.",
    "job_cancelled": "🚫 Scan cancelled – {name}",
    "btn_cancel": "🚫 Cancel",
    "cancelled_count": "🚫 Cancelled {count} scan(s).",
    "nothing_to_cancel": "There is nothing to cancel.",
    "no_active": "No scans in progress.",
    "active_title": "<b>Scans in progress</b>",
    # History
    "history_title": "<b>Your scans</b> ({total})",
    "history_empty": "You have no stored scans.",
    "report_missing": "Report not found. It may have expired.",
    "btn_newer": "◀️ Newer",
    "btn_older": "Older ▶️",
    # Settings
    "settings_title": "⚙️ <b>Settings</b>",
    "settings_language": "Language: {value}",
    "settings_detail": "Report style: {value}",
    "settings_rep": "Hash lookup at {provider}: {value}",
    "detail_on": "detailed",
    "detail_off": "short",
    "on": "on",
    "off": "off",
    "rep_consent": (
        "Enable hash lookup?\n\nThe SHA-256 hash of every file you send will be transmitted to "
        "{provider}. The file and its name are not sent. A hash can reveal that you have a "
        "particular file if that file is already known to the service."
    ),
    "rep_yes": "Enable",
    "rep_no": "Leave off",
    # Report
    "verdict_no_threats": "NO THREATS DETECTED",
    "verdict_suspicious": "SUSPICIOUS",
    "verdict_malicious": "MALICIOUS",
    "verdict_partial": "PARTIALLY SCANNED",
    "verdict_failed": "SCAN FAILED",
    "verdict_unsupported": "UNSUPPORTED",
    "verdict_encrypted": "ENCRYPTED / PASSWORD PROTECTED",
    "action_no_threats": "No action needed. Stay careful with files from people you do not know.",
    "action_suspicious": "Do not open this file unless you trust its source and expected it. Ask the sender through another channel.",
    "action_malicious": "Do not open this file. Delete it. If you already opened it, disconnect the device from the network and run a full antivirus scan.",
    "action_partial": "Nothing was found in the parts that were checked, but some were not. Treat the file with caution.",
    "action_failed": "The file was not checked. Do not treat it as safe. Try again later.",
    "action_unsupported": "The format was not recognised, so only basic checks were possible. Do not treat the file as safe.",
    "action_encrypted": "The content is locked and could not be checked. Unpack it only if you trust the sender, then scan the contents.",
    "disclaimer": "No scanner detects all malware. A result without detections does not guarantee that the file is safe.",
    "r_title": "Scan report",
    "r_file": "File",
    "r_size": "Size",
    "r_type": "Type",
    "r_id": "Scan ID",
    "r_threats": "Detected threats",
    "r_suspicious": "Suspicious findings",
    "r_warnings": "Notes (do not affect the verdict)",
    "r_engines": "Engines",
    "r_coverage": "Coverage",
    "r_limits": "Not checked",
    "r_unavailable": "Unavailable or failed engines",
    "r_signatures": "Virus definitions",
    "r_time": "Scanned",
    "r_duration": "Duration",
    "r_action": "Recommended action",
    "r_inside": "in",
    "r_more": "… and {count} more in the JSON report",
    "r_reused": "Result reused from an identical file, same engine versions",
    "r_none": "none",
    "r_unknown": "unknown",
    "cov_complete": "complete",
    "cov_partial": "partial",
    "cov_none": "none",
    "engine_clamav": "ClamAV antivirus",
    "engine_yara": "YARA rules",
    "engine_file_type": "File identification",
    "engine_document": "Document analysis",
    "engine_executable": "Program analysis",
    "engine_archive": "Archive analysis",
    "engine_reputation": "Hash reputation",
    "engine_worker": "Scan worker",
    "es_completed": "completed",
    "es_partial": "incomplete",
    "es_skipped": "not applicable",
    "es_unavailable": "unavailable",
    "es_timeout": "timed out",
    "es_error": "failed",
    "lim_encrypted": "password-protected content",
    "lim_depth": "archives nested too deeply",
    "lim_entries": "too many files in the archive",
    "lim_size": "size limit reached",
    "lim_ratio": "extreme compression (possible archive bomb)",
    "lim_time": "time limit reached",
    "lim_corrupt": "damaged or unreadable structure",
    "lim_unsupported": "unsupported format",
    "lim_no_deep_analysis": "no in-depth analysis for this format",
    "lim_engine_limit": "engine limit reached",
    "lim_unidentified": "file type not recognised",
    "btn_json": "⬇️ JSON",
    "btn_pdf": "⬇️ PDF",
    "btn_history": "🕘 History",
    # Administration
    "admin_title": "🛠 <b>Administration</b>",
    "admin_body": (
        "Queue: {queued} waiting, {running} running\n"
        "Last 24 h: {last_day} scans, {failed} failed\n"
        "Engines: {available} of {engines} available\n"
        "Virus definitions: {signatures}\n\n"
        "<code>/admin allow ID</code> – grant access\n"
        "<code>/admin block ID</code> – revoke access\n"
        "<code>/admin reset ID</code> – use the configured default"
    ),
    "admin_usage": "Usage: <code>/admin allow|block|reset ID</code>",
    "admin_not_self": "Administrators are defined in the configuration and cannot be changed here.",
    "admin_done": "✅ Access for <code>{user_id}</code>: {access}",
    "access_allowed": "allowed",
    "access_blocked": "blocked",
    "access_default": "default",
    "btn_health": "❤️ Health",
    "btn_stats": "📊 Statistics",
    "btn_update": "🔄 Update definitions",
    "health_title": "<b>Engine status</b>",
    "health_none": "No status yet. The scan worker has not reported.",
    "health_stale": "⚠️ The last status report is {minutes} min old. The scan worker may be down.",
    "stats_title": "<b>Statistics</b>",
    "stats_body": (
        "Users: {users}\n"
        "Scans: {last_day} in 24 h, {last_week} in 7 days\n"
        "Failed in 24 h: {failed}\n"
        "Reused results in 7 days: {reused}\n"
        "Queue: {queued} waiting (oldest {oldest} s), {running} running\n"
        "Duration in 7 days: average {average} s, longest {slowest} s"
    ),
    "stats_verdicts": "<b>Verdicts, 7 days</b>",
    "stats_failures": "<b>Engine failures, 24 h</b>",
    "stats_resources": "<b>Bot process</b>\nMemory: {memory} MB · System load: {load} · Free scan storage: {disk} MB",
    "update_started": "🔄 Update requested. I will report the result here.",
    "update_pending": "An update is already running.",
    "update_ok": "✅ Virus definitions: version {after} (before: {before}).\n{message}",
    "update_failed": "❌ The update failed: {message}\nThe existing definitions (version {before}) remain in use.",
}
