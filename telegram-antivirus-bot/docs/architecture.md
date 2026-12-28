# Architecture

## Components (production profile)

```mermaid
flowchart LR
    TG[Telegram Bot API]
    REP[Hash reputation<br/>optional]
    MIR[ClamAV mirror]

    subgraph egress["network with internet access"]
        BOT["bot<br/>holds the token<br/>access, download, reports"]
        UPD["signature-updater<br/>freshclam"]
    end
    subgraph backend["internal network: backend"]
        PG[(PostgreSQL)]
        RD[(Redis queue)]
        API["api<br/>health and metrics"]
    end
    subgraph scan["internal network: scan"]
        WRK["worker<br/>no token, no internet"]
        SBX["sandbox child process<br/>one per parser"]
        CLAM[clamd]
    end
    Q[/"quarantine volume<br/>in memory, noexec"/]
    DB[/"definitions volume"/]
    CTL[/"control volume"/]

    TG <-->|HTTPS| BOT
    BOT -.->|SHA-256, opt-in| REP
    UPD -->|HTTPS| MIR
    BOT --> PG
    BOT -->|job ID| RD
    BOT -->|write| Q
    RD --> WRK
    WRK --> PG
    WRK -->|read, then delete| Q
    WRK -->|file stream| CLAM
    WRK --> SBX
    WRK <-->|update request| CTL
    CTL <--> UPD
    UPD --> DB
    DB --> CLAM
    API --> PG
```

The bot and the worker share no secret that would let one act as the other. A flaw in
a file parser is confined to a child process in a container without a bot token or
internet access.

The `dev` profile runs everything except ClamAV and the updater in one container
with SQLite.

## Scan sequence

```mermaid
sequenceDiagram
    actor U as User
    participant B as bot
    participant P as PostgreSQL
    participant W as worker
    participant S as sandbox
    participant C as clamd
    U->>B: file
    B->>B: access, rate limit, size, quota, free space
    B->>B: download to quarantine, SHA-256
    opt provider configured and user opted in
        B->>B: hash lookup
    end
    B->>P: job
    B->>W: job ID (Redis)
    W->>C: engine and definition versions
    W->>P: look for a reusable result
    alt identical file, same versions
        W->>P: copy of the report
    else
        W->>S: identify type
        W->>S: unpack within limits
        par
            W->>C: file and extracted members
        and
            W->>S: YARA, documents, programs
        end
        W->>W: verdict
        W->>P: report
    end
    W->>W: delete file
    B->>P: poll every second
    B->>U: progress, then report
```

**Progress** shows steps that really happened. The worker writes its current stage to
the database, and the bot, the only component that can talk to Telegram, displays it.

**The cache lookup happens in the worker**, not before queueing as the original
specification describes. Only the worker knows the live engine and definition
versions; an earlier lookup could return a result made with outdated definitions.

**Lost jobs:** the database is the source of truth. Jobs whose queue entry
disappears are queued again after two minutes. Jobs of a crashed worker are marked as
failed, and the user is told that the file was not checked.

## Sandbox

Each parser call starts `python -m app.scanners.sandbox_child` with an empty
environment. It loads its libraries, gives up its permissions, and only then opens
the file.

| Restriction | How |
|---|---|
| No new processes | `RLIMIT_NPROC=0` and an audit hook |
| No network | Audit hook; the container has no internet either |
| Memory, CPU time, file size, open files | `setrlimit` |
| Run time | The process group is killed at the deadline |
| Output | At most 8 MB, validated against a schema |

## Database

```mermaid
erDiagram
    users ||--o| user_preferences : has
    users ||--o{ scan_jobs : sends
    users ||--o{ scan_reports : owns
    scan_jobs ||--o| scan_reports : produces
    scan_reports ||--o{ scanner_results : contains
    scanner_results ||--o{ detections : lists
    scan_reports ||--o{ hash_cache : "reused through"

    users {
        bigint id PK "Telegram ID"
        string access "default, allowed, blocked"
        datetime created_at
        datetime last_seen_at
    }
    user_preferences {
        bigint user_id PK, FK
        string language
        bool detailed_reports
        bool reputation_opt_in "default false"
    }
    scan_jobs {
        bigint id PK
        string scan_id UK "random"
        bigint user_id FK
        bigint chat_id
        bigint message_id
        string filename
        bigint file_size
        string sha256
        string storage_name "null after deletion"
        string status
        string stage
        string error
        json external_results
        datetime created_at
        datetime started_at
        datetime finished_at
        datetime notified_at
    }
    scan_reports {
        bigint id PK
        bigint job_id FK, UK
        bigint user_id FK
        string verdict
        json reasons
        string coverage
        json identity
        string signature_version
        datetime signature_date
        int duration_ms
        bool from_cache
        datetime scanned_at
        datetime created_at
        datetime expires_at
    }
    scanner_results {
        bigint id PK
        bigint report_id FK
        string engine
        string version
        string status
        json limitations
        json errors
        json details
        bool encrypted
        int duration_ms
    }
    detections {
        bigint id PK
        bigint result_id FK
        string name
        string kind "confirmed, heuristic, warning"
        string category
        text evidence
        text object_path
    }
    hash_cache {
        string cache_key PK
        string sha256
        bigint report_id FK
        datetime created_at
        datetime expires_at
    }
    audit_logs {
        bigint id PK
        bigint actor_id
        string action
        string target
        string outcome
        datetime created_at
    }
    engine_status {
        string engine PK
        bool available
        string version
        string signature_version
        datetime signature_date
        string detail
        datetime checked_at
    }
    signature_updates {
        bigint id PK
        bigint requested_by
        bigint chat_id
        string status
        string version_before
        string version_after
        string message
        datetime created_at
        datetime finished_at
        datetime notified_at
    }
```

`audit_logs`, `engine_status` and `signature_updates` deliberately have no foreign
keys, so the audit trail survives when a user's data is deleted. Deleting a job
removes its report, results, detections and cache entry.

## Source layout

| Path | Content |
|---|---|
| `app/bot/` | Telegram handlers, access guard, messages, report rendering |
| `app/scanners/` | Engines, the shared adapter interface, sandbox |
| `app/services/` | Intake, scan coordination, verdict, cache, retention |
| `app/workers/` | Queue, scan worker, periodic tasks |
| `app/database/` | Models, repositories, migrations |
| `app/api/` | Health and metrics |
| `rules/` | YARA rules and their hash-pinned manifest |
