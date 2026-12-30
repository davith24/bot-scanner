"""Entry point of the isolated analysis process.

Order matters: libraries are imported, restrictions are applied, and only then
is the untrusted file opened.
"""

import contextlib
import os
import resource
import sys
import time
from importlib.metadata import PackageNotFoundError, version
from typing import Any

from app.scanners.isolation import SandboxOptions, SandboxRequest, SandboxResponse

_BLOCKED_EVENTS = (
    "subprocess.Popen",
    "os.exec",
    "os.system",
    "os.posix_spawn",
    "os.fork",
    "os.forkpty",
    "pty.spawn",
    "socket.connect",
    "socket.bind",
    "socket.sendto",
    "socket.getaddrinfo",
    "webbrowser.open",
)


def _set_limit(kind: int, value: int) -> None:
    _, hard = resource.getrlimit(kind)
    if hard != resource.RLIM_INFINITY:
        value = min(value, hard)
    # macOS rejects some limits; production runs on Linux where all of them apply.
    with contextlib.suppress(ValueError, OSError):
        resource.setrlimit(kind, (value, value))


def restrict(options: SandboxOptions, largest_input: int) -> None:
    """Drop the ability to spawn processes, use the network or exhaust resources."""
    _set_limit(resource.RLIMIT_CORE, 0)
    _set_limit(resource.RLIMIT_CPU, int(options.time_budget) + 5)
    _set_limit(resource.RLIMIT_NOFILE, 128)
    _set_limit(resource.RLIMIT_FSIZE, options.max_total_bytes + 1024 * 1024)
    if sys.platform == "linux":
        _set_limit(resource.RLIMIT_AS, options.memory_bytes + 3 * largest_input)
        if os.geteuid() != 0:
            _set_limit(resource.RLIMIT_NPROC, 0)

    def guard(event: str, _args: tuple[Any, ...]) -> None:
        if event in _BLOCKED_EVENTS:
            raise PermissionError(f"blocked in sandbox: {event}")

    sys.addaudithook(guard)


def _library_versions() -> dict[str, str]:
    def lib(name: str) -> str:
        try:
            return f"{name} {version(name)}"
        except PackageNotFoundError:
            return ""

    result = {
        "document": ", ".join(filter(None, (lib("oletools"), lib("pypdf")))),
        "executable": ", ".join(filter(None, (lib("pefile"), lib("pyelftools"), lib("macholib")))),
    }
    with contextlib.suppress(Exception):
        from libarchive import ffi

        number = ffi.version_number()
        result["archive"] = (
            f"libarchive {number // 1_000_000}.{number // 1000 % 1000}.{number % 1000}"
        )
    from app.scanners.file_type import preload

    result["identify"] = preload()
    with contextlib.suppress(Exception):
        import yara

        result["yara"] = f"yara {yara.__version__}"
    return result


def handle(request: SandboxRequest) -> SandboxResponse:
    options = request.options
    deadline = time.monotonic() + options.time_budget
    paths = [obj.path for obj in request.objects]
    if request.path is not None:
        paths.append(request.path)
    largest = max((path.stat().st_size for path in paths), default=0)

    # Libraries are loaded before the restrictions apply. This is essential on
    # Linux, where finding a shared library starts a helper process.
    if request.task == "versions":
        return SandboxResponse(versions=_library_versions())
    if request.task == "identify":
        from app.scanners.file_type import identify
        from app.scanners.file_type import preload as preload_libmagic

        preload_libmagic()
        assert request.path is not None  # noqa: S101
        restrict(options, largest)
        return SandboxResponse(identity=identify(request.path, request.name))
    if request.task == "archive":
        import libarchive  # noqa: F401

        from app.scanners.archive import ArchiveWalker
        from app.scanners.file_type import preload as preload_libmagic

        preload_libmagic()
        restrict(options, largest)
        walker = ArchiveWalker(options, deadline)
        walker.walk(request.objects[0])
        return SandboxResponse(result=walker.result, objects=walker.objects)
    if request.task == "yara":
        import yara  # noqa: F401

        from app.scanners.yara import match_objects

        restrict(options, largest)
        return SandboxResponse(result=match_objects(request.objects, options, deadline))
    if request.task == "document":
        from app.scanners.document import analyze_documents, preload

        preload({obj.identity.format_id for obj in request.objects})
        restrict(options, largest)
        return SandboxResponse(result=analyze_documents(request.objects, deadline))
    from app.scanners.executable import analyze_executables, preload_parsers

    preload_parsers()
    restrict(options, largest)
    return SandboxResponse(result=analyze_executables(request.objects, deadline))


def main() -> None:
    # Parsers may print; keep stdout for the response only.
    channel = os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)
    request = SandboxRequest.model_validate_json(sys.stdin.buffer.read())
    response = handle(request)
    channel.write(response.model_dump_json().encode())
    channel.flush()


if __name__ == "__main__":
    main()
